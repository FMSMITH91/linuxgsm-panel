"""Part 6 of the unit suite. Imported for its side effects."""
from unit.part01 import (N, NS, SO, _R20dOver, _r21d_urlopen_of, _modfiles, _modpath, _modsrc, _privmod, _sm_core, _sm_cron, _sm_firewall, _sm_hosts, _sub, _ufw_raises_verb, _r13d_window, check, eq, skip, glob, json, os, re, sys)  # noqa: F401,E402

from unit.part05 import (_SMOKE_SUITE_FILES, _ast_scan, _helper, _helper_path, _ilu, _machinery, _priv, _re, _root, _shutil, _sp, _t, _tempfile, _time)  # noqa: F401,E402

# Every git this part runs, its own fixtures' and install.sh's under bash alike, reads no global or
# system config, as on CI's runner (review 1022a lead: 1017c cleared it in _rs_git/_ru_git only, and
# _rs_case's install.sh, _pad_history, _ru_target and the direct premise runs still read the
# developer's ~/.gitconfig, where a hooksPath or url.*.insteadOf would act on these temp repos).
# Put back at the end of the part.
_r34d_git_saved = {_k: os.environ.get(_k) for _k in ("GIT_CONFIG_GLOBAL", "GIT_CONFIG_NOSYSTEM")}
os.environ["GIT_CONFIG_GLOBAL"], os.environ["GIT_CONFIG_NOSYSTEM"] = os.devnull, "1"
check("ufw: _ufw_is_active is false for empty output", _sm_firewall._ufw_is_active("") is False)
check("ufw: _ufw_is_active is not fooled by the word active elsewhere",
      _sm_firewall._ufw_is_active("To    Action\n22    ALLOW  # keep this rule active") is False)

# ── The sshd port change, exercised for real ──────────────────────────────────────────────────
# This is the one privileged sequence whose failure mode is "the operator cannot reach the machine
# any more", so it is tested against a sandboxed filesystem rather than by asserting the argv. The
# property that matters is the ROLLBACK: whatever the host looked like before, a failed change puts
# it back exactly.
_sandbox = _tempfile.mkdtemp(prefix="panel-sshd-")
os.makedirs(os.path.join(_sandbox, "etc/ssh/sshd_config.d"))
os.makedirs(os.path.join(_sandbox, "etc/fail2ban"))


def _sandboxed_helper():
    """The helper module, with every path it writes redirected under a temp dir."""
    _spec = _ilu.spec_from_loader("ph_sandbox",
                                  _machinery.SourceFileLoader("ph_sandbox", _helper_path))
    _m = _ilu.module_from_spec(_spec)
    _spec.loader.exec_module(_m)
    _m.SSHD_DROPIN = _sandbox + _m.SSHD_DROPIN
    _m.SSHD_DROPIN_BAK = _m.SSHD_DROPIN + ".bak"
    _m.WRITE_TARGETS = dict(_m.WRITE_TARGETS,
                            **{"sshd-port-dropin": (_m.SSHD_DROPIN, 0o644)})
    _m.F2B_JAIL_LOCAL = os.path.join(_sandbox, "etc/fail2ban/jail.local")
    return _m


_h = _sandboxed_helper()

# (a) No drop-in before -> a failed change must leave no drop-in. Getting this wrong leaves an
#     empty file that sshd reads, which is how a "rollback" locks someone out.
_h.do_sshd_backup([], None)
check("sshd: backing up a host with no drop-in creates no snapshot",
      not os.path.exists(_h.SSHD_DROPIN_BAK))
_h.do_write_file(["sshd-port-dropin"], "Port 2222\nPort 22\n")
_h.do_sshd_restore([], None)
check("sshd: rolling back a host that had no drop-in removes the file entirely",
      not os.path.exists(_h.SSHD_DROPIN))

# (b) An existing drop-in must come back byte-identical, comments and all.
_ORIGINAL = "# the operator's own file\nPort 22\nListenAddress 10.0.0.1:22\n"
open(_h.SSHD_DROPIN, "w").write(_ORIGINAL)
_h.do_sshd_backup([], None)
_h.do_write_file(["sshd-port-dropin"], "Port 2222\nPort 22\n")
check("sshd: the new drop-in is what got written",
      open(_h.SSHD_DROPIN).read() == "Port 2222\nPort 22\n")
_h.do_sshd_restore([], None)
check("sshd: rolling back restores the previous drop-in byte for byte",
      open(_h.SSHD_DROPIN).read() == _ORIGINAL)
# The restore COPIES the snapshot back and keeps it (review 1022b's integration), so a second run
# is the first again; it is not a *.conf, so sshd never reads it, and the next backup replaces it.
check("sshd: and the snapshot is kept, so the restore run again restores the same file",
      os.path.exists(_h.SSHD_DROPIN_BAK) and _h.do_sshd_restore([], None) == 0
      and open(_h.SSHD_DROPIN).read() == _ORIGINAL)

# A rollback that changes permissions is not a rollback. There was a chmod 0o644 on the restore
# path, which both widened the file and threw away whatever mode the operator had set.
import stat as _stat
os.chmod(_h.SSHD_DROPIN, 0o600)
_hardened = open(_h.SSHD_DROPIN).read()
_h.do_sshd_backup([], None)
_h.do_write_file(["sshd-port-dropin"], "Port 2222\n")
_h.do_sshd_restore([], None)
check("sshd: rolling back restores the file's MODE, not just its content",
      _stat.S_IMODE(os.stat(_h.SSHD_DROPIN).st_mode) == 0o600
      and open(_h.SSHD_DROPIN).read() == _hardened,
      oct(_stat.S_IMODE(os.stat(_h.SSHD_DROPIN).st_mode)))

# (c) Discarding the snapshot on success is idempotent — the success path runs it once, but a
#     retry must not turn into an error.
_h.do_sshd_backup([], None)
_h.do_sshd_discard_backup([], None)
_h.do_sshd_discard_backup([], None)
check("sshd: discarding the snapshot twice is not an error",
      not os.path.exists(_h.SSHD_DROPIN_BAK))

# (d) The fail2ban jail edit must touch ONLY the [sshd] section. The sed range it replaces
#     (/^\[sshd\]/,/^\[/) was doing the same job with a regex running as root.
_jail = _h.F2B_JAIL_LOCAL
open(_jail, "w").write("[DEFAULT]\nbantime = 1h\nport = 9999\n\n"
                       "[sshd]\nenabled = true\nport = 22\nmaxretry = 5\n\n"
                       "[nginx]\nport = 80\n")
_h.do_f2b_sshd_ports(["2222,22"], None)
_jail_after = open(_jail).read()
check("f2b: the [sshd] jail gets the new port list",
      "port = 2222,22" in _jail_after.split("[sshd]")[1])
check("f2b: [DEFAULT]'s port is left alone",
      "port = 9999" in _jail_after.split("[sshd]")[0])
check("f2b: another jail's port is left alone", "port = 80" in _jail_after)
os.chmod(_jail, 0o640)
_h.do_f2b_sshd_ports(["22"], None)
check("f2b: editing jail.local keeps the mode it already had",
      _stat.S_IMODE(os.stat(_jail).st_mode) == 0o640,
      oct(_stat.S_IMODE(os.stat(_jail).st_mode)))
os.remove(_jail)          # the case below needs the file gone: until now it ran with jail.local in place
check("f2b: a host with no jail.local is a no-op, not a failure (and the helper does not create one)",
      _h.do_f2b_sshd_ports(["22"], None) == 0 and not os.path.lexists(_jail))

# (e) The deferred reboot must RETURN IMMEDIATELY and fire later — that is the whole reason it was
#     a backgrounded subshell. Run in a subprocess against a fake reboot binary, so this can be
#     asserted without the suite rebooting the machine it is running on.
_fake_reboot = os.path.join(_sandbox, "fake-reboot")
_marker = os.path.join(_sandbox, "fired")
open(_fake_reboot, "w").write("#!/bin/sh\necho fired > %s\n" % _marker)
# nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions -- a stand-in program in this test's temp dir
os.chmod(_fake_reboot, 0o755)  # nosec B103 - a stand-in program in this test's temp dir
_probe = (
    "import importlib.util as u, importlib.machinery as m, time, sys;"
    "s=u.spec_from_loader('p', m.SourceFileLoader('p', %r));"
    "mod=u.module_from_spec(s); s.loader.exec_module(mod);"
    "mod.resolve=lambda p: %r; mod.REBOOT_DELAY_SECONDS=1;"
    # The no-systemd path: on a host booted with systemd the helper asks for a transient timer
    # instead (part31 drives that one, with systemd-run stubbed).
    "mod.SYSTEMD_BOOTED_DIR='/nonexistent-systemd-dir';"
    "t=time.time(); mod.do_reboot_delayed([], None);"
    "print('ELAPSED=%%.2f' %% (time.time()-t))" % (_helper_path, _fake_reboot)
)
try:
    _r = _sp.run([sys.executable, "-c", _probe], capture_output=True, text=True, timeout=60)
    _parts = _r.stdout.strip().rsplit("ELAPSED=", 1)
    _elapsed = float(_parts[1]) if len(_parts) == 2 else 9.0   # no marker -> treat as a failure
    check("reboot: the call returns at once instead of blocking for the delay",
          _elapsed < 0.5, _r.stdout.strip() + _r.stderr.strip()[:80])
    check("reboot: nothing has fired yet when it returns", not os.path.exists(_marker))
    _t_end = _time.time() + 8
    while not os.path.exists(_marker) and _time.time() < _t_end:
        _time.sleep(0.2)
    check("reboot: the detached child fires after the delay", os.path.exists(_marker))
except OSError as _e:                       # a sandbox that forbids fork should not fail the suite
    skip("reboot: the detached child fires after the delay", _e)
except Exception as _e:  # noqa: BLE001 - anything else is the code's answer, and fails by name
    # A probe that BLOCKED past its 60 s (TimeoutExpired — the regression this exists for) or
    # printed no number used to land in the skip above: a SKIP, under a reason about sandboxes.
    check("reboot: the call returns at once instead of blocking for the delay", False,
          "the probe did not answer: %r" % (_e,))

_shutil.rmtree(_sandbox, ignore_errors=True)


# ── The three transports, including the one every existing install is actually on ──────────────
# run_privileged() has three paths and until now the suite exercised none of them. That matters
# most for the middle one: a host only gains the helper when install.sh is next run as ROOT, and
# the panel cannot place a root-owned file outside its own checkout — so every already-deployed
# install is running the fallback right now. If it were wrong, the firewall, fail2ban, apt and user
# management would all be broken on exactly the hosts that upgraded.
_T_LOCAL = NS(is_local=True, auth_method="local", sudo_enabled=True, linuxgsm_user="")
_T_REMOTE = NS(is_local=False, auth_method="key", sudo_enabled=True, linuxgsm_user="", host="h")
_T_SAMPLE = [
    ("ufw-allow-port", ["27015", "codserver"], "ufw allow 27015 comment codserver 2>&1"),
    ("f2b-unban", ["sshd", "203.0.113.5"], "fail2ban-client set sshd unbanip 203.0.113.5 2>&1"),
    ("service-restart", ["fail2ban"], "systemctl restart fail2ban 2>&1"),
    ("apt-install", ["curl"], "DEBIAN_FRONTEND=noninteractive apt-get install -y curl 2>&1"),
    ("journal", ["ssh", "400"], "journalctl -u ssh -u sshd --no-pager -n 400 2>&1"),
    ("user-remove-home", ["codserver"], "rm -rf -- /home/codserver 2>&1"),
]

_orig_rl, _orig_rc2, _orig_argv = _sm_core._run_local, _sm_core.run_command, _sm_core._exec_local_argv
_orig_helper_state = dict(_sm_core._HELPER_STATE)
try:
    # (a) local, helper NOT installed -> the pre-helper shell string, unchanged.
    _seen = []
    _sm_core._run_local = lambda cmd, timeout=30, sudo=False: (_seen.append((cmd, sudo)), ("", "", 0))[1]
    _sm_core._HELPER_STATE["present"] = False
    for _v, _a, _want in _T_SAMPLE:
        _sm_core.run_privileged(_T_LOCAL, _v, _a, timeout=5)
    check("transport: with no helper installed, the local path runs the pre-helper command",
          [c for c, _s in _seen] == [_sm_core._R19A_C_LOCALE + w for _v, _a, w in _T_SAMPLE],
          str([c for c, _s in _seen][:2]))
    check("transport: and it still escalates (sudo=True), or nothing privileged would work",
          all(_s is True for _c, _s in _seen))

    # (b) local, helper installed -> argv through the helper, and no shell anywhere.
    _argvs = []
    _sm_core._exec_local_argv = lambda argv, timeout=30, stdin_text=None: (
        _argvs.append(argv), ("", "", 0))[1]
    _sm_core._HELPER_STATE["present"] = True
    for _v, _a, _w in _T_SAMPLE:
        _sm_core.run_privileged(_T_LOCAL, _v, _a, timeout=5)
    # Guarded: if run_privileged took the SHELL path instead, _argvs stays empty and
    # `all(... for a in [])` is True — the check that owns the sudo boundary's argv discipline
    # would pass while the boundary was gone. (Today an IndexError five lines down happens to
    # catch it; that is an accident, not a gate.)
    check("transport: the argv path was actually taken, so the next checks examine a call",
          len(_argvs) == len(_T_SAMPLE),
          "%d of %d calls captured — the argv checks would be vacuous" % (len(_argvs),
                                                                          len(_T_SAMPLE)))
    check("transport: with the helper installed, the local path invokes it with argv",
          _argvs and all(a[:3] == ["sudo", "-n", _priv.HELPER_PATH] for a in _argvs),
          str(_argvs[:1]))
    check("transport: the helper path never builds a shell command",
          not any("bash" in x or "2>&1" in x for a in _argvs for x in a), str(_argvs[:1]))
    check("transport: the verb and its arguments arrive as separate argv elements",
          _argvs[0][3:] == ["ufw-allow-port", "27015", "codserver"], str(_argvs[0]))

    # (c) remote -> the shell string over SSH, whatever the local helper situation is.
    _rem = []
    _sm_core.run_command = lambda s_, c, **k: (_rem.append((c, k.get("sudo"))), ("", "", 0))[1]
    for _v, _a, _w in _T_SAMPLE:
        _sm_core.run_privileged(_T_REMOTE, _v, _a, timeout=5)
    check("transport: a remote host gets the same command it always got",
          [c for c, _s in _rem] == [_sm_core._R19A_C_LOCALE + w for _v, _a, w in _T_SAMPLE],
          str([c for c, _s in _rem][:2]))
    check("transport: the local helper being present does not change what a remote receives",
          all(_s is True for _c, _s in _rem))
finally:
    _sm_core._run_local, _sm_core.run_command, _sm_core._exec_local_argv = _orig_rl, _orig_rc2, _orig_argv
    _sm_core._HELPER_STATE.clear()
    _sm_core._HELPER_STATE.update(_orig_helper_state)


# ── the panel host's own Firewall card, on a row with sudo_enabled off ────────────────────────
# remote_ufw_status is the one caller that passes sudo=None, and run_privileged used to read that
# as the ROW's sudo_enabled on the panel host too. The real test panel's own row has it off (a
# probe script inserted it; the panel creates that row with it on), so the read ran `ufw status
# numbered` as the panel's account beside the helper its sudoers grant allows, and
# GET /api/remote/1/firewall answered permission_denied. sudo_enabled is a remote's SSH setting:
# on the panel host a sudo=None read always escalates, and a remote still honours the row, over
# paramiko and over the Tailscale ssh CLI alike (each transport reads the row itself).
import shlex as _shlex_phf  # noqa: E402

_PHF_LOCAL = NS(is_local=True, auth_method="key", sudo_enabled=False, linuxgsm_user="",
                host="127.0.0.1", port=22, username="root", id=9601, name="this-host")
_PHF_REMOTE_OFF = NS(is_local=False, auth_method="key", sudo_enabled=False, linuxgsm_user="",
                     host="h", port=22, username="root", id=9602, name="r-off")
_PHF_REMOTE_ON = NS(is_local=False, auth_method="key", sudo_enabled=True, linuxgsm_user="",
                    host="h", port=22, username="admin", id=9603, name="r-on")
_PHF_TS_OFF = NS(is_local=False, auth_method="tailscale", sudo_enabled=False, linuxgsm_user="",
                 host="box.ts.net", port=22, username="root", id=9604, name="ts-off")
_PHF_TS_ON = NS(is_local=False, auth_method="tailscale", sudo_enabled=True, linuxgsm_user="",
                host="box.ts.net", port=22, username="admin", id=9605, name="ts-on")
_PHF_HELPER = ["sudo", "-n", _priv.HELPER_PATH, "ufw-status", "numbered"]
_PHF_LISTING = ("Status: active\n\n     To                         Action      From\n"
                "     --                         ------      ----\n"
                "[ 1] Anywhere on tailscale0     ALLOW IN    Anywhere\n")
_phf_argvs, _phf_shell, _phf_wire = [], [], []


def _phf_exec_argv(argv, timeout=30, stdin_text=None):
    """The host as it answers: the helper lists the rules, ufw run as the panel's account refuses."""
    _phf_argvs.append(list(argv))
    if list(argv[:3]) == _PHF_HELPER[:3]:
        return _PHF_LISTING, "", 0
    return "", "ERROR: You need to be root to run this script", 1


class _PhfChan:
    """A finished paramiko exec channel with nothing to read."""
    def shutdown_write(self):
        return None

    def settimeout(self, _t):
        return None

    def recv_ready(self):
        return False

    def recv_stderr_ready(self):
        return False

    def recv(self, _n):
        return b""

    def recv_stderr(self, _n):
        return b""

    def exit_status_ready(self):
        return True

    def recv_exit_status(self):
        return 0


class _PhfStd:
    channel = _PhfChan()

    def write(self, _t):
        return None

    def flush(self):
        return None


def _phf_exec_command(cmd, timeout=None):
    _phf_wire.append(cmd)
    return _PhfStd(), _PhfStd(), _PhfStd()


_phf_saved = (_sm_core._run_local, _sm_core._exec_local_argv, _sm_core.get_connection,
              _sm_firewall._annotate_firewall_protection, dict(_sm_core._HELPER_STATE))
_phf_ts_saved = (_sm_core.subprocess, _sm_core._collect_capped, _sm_core._resolve_ts_host,
                 _sm_core._ssh_mux_opts)
_phf_ts_argvs = []
try:
    _sm_core._exec_local_argv = _phf_exec_argv
    _sm_core._run_local = lambda cmd, timeout=30, sudo=False, **k: (
        _phf_shell.append((cmd, sudo)), ("", "", 0))[1]
    _sm_core.get_connection = lambda s, **k: NS(exec_command=_phf_exec_command)
    # The lock-out annotations read tailscale and sshd state; what is under test is the status.
    _sm_firewall._annotate_firewall_protection = lambda s, enabled, groups: groups
    _sm_core._HELPER_STATE["present"] = True
    _sm_core.run_privileged(_PHF_LOCAL, "ufw-status", ["numbered"], timeout=5, sudo=None)
    eq("panel-host firewall: a local row with sudo_enabled off still reads ufw through the helper",
       _phf_argvs[-1:], [_PHF_HELPER])
    _phf_argvs.clear()
    _phf_st = _sm_firewall.remote_ufw_status(_PHF_LOCAL)
    check("panel-host firewall: the card's own reader gets the rules, not permission_denied",
          _phf_st.get("installed") is True and _phf_st.get("enabled") is True
          and len(_phf_st.get("rules") or []) == 1 and not _phf_st.get("permission_denied")
          and _phf_argvs == [_PHF_HELPER], repr((_phf_st, _phf_argvs)))
    # Positive control: an EXPLICIT sudo=False is still the tool itself, unescalated.
    _phf_argvs.clear()
    _sm_core.run_privileged(_PHF_LOCAL, "ufw-status", ["numbered"], timeout=5, sudo=False)
    check("panel-host firewall: an explicit sudo=False still runs the tool directly, no sudo",
          len(_phf_argvs) == 1 and _phf_argvs[0][0] != "sudo"
          and _phf_argvs[0][1:] == ["status", "numbered"], repr(_phf_argvs))
    # No helper yet: the pre-helper escalated shell form, as every other verb takes there.
    _sm_core._HELPER_STATE["present"] = False
    _phf_argvs.clear()
    _sm_core.run_privileged(_PHF_LOCAL, "ufw-status", ["numbered"], timeout=5, sudo=None)
    check("panel-host firewall: with no helper, it is the escalated shell form, not ufw as the panel",
          _phf_argvs == [] and _phf_shell[-1:] == [(_sm_core._R19A_C_LOCALE
                                                    + _priv.remote_command("ufw-status", ["numbered"]),
                                                    True)], repr((_phf_argvs, _phf_shell[-1:])))
    # A REMOTE still honours its row: off sends the bare command, on the `sudo bash -c` form.
    _sm_core._HELPER_STATE["present"] = True
    _sm_firewall.remote_ufw_status(_PHF_REMOTE_OFF)
    _sm_firewall.remote_ufw_status(_PHF_REMOTE_ON)
    eq("panel-host firewall: a remote's sudo_enabled still decides whether its ufw read escalates",
       [c.startswith(_sm_core._R20A_SUDO_C + "sudo bash -c ") for c in _phf_wire], [False, True])
    eq("panel-host firewall: ...and the unescalated one is the bare ufw read (the gate has a subject)",
       _phf_wire[:1], [_sm_core._R19A_C_LOCALE + _priv.remote_command("ufw-status", ["numbered"])])
    # ...and over Tailscale, whose transport (_run_via_ssh_cli) does its own defaulting from the
    # row rather than paramiko's. The remote command is the last word of the ssh argv it builds.
    _sm_core.subprocess = NS(Popen=lambda argv, **k: (_phf_ts_argvs.append(list(argv)),
                                                      NS(kill=lambda: None))[1],
                             PIPE="PIPE", DEVNULL="DEVNULL")
    _sm_core._collect_capped = lambda p, t, kill, threads, stdin_bytes=None: (b"", b"", 0, False)
    _sm_core._resolve_ts_host = lambda s: s.host
    _sm_core._ssh_mux_opts = lambda: []
    _sm_firewall.remote_ufw_status(_PHF_TS_OFF)
    _sm_firewall.remote_ufw_status(_PHF_TS_ON)
    _phf_ts_cmd = _sm_core._R19A_C_LOCALE + _priv.remote_command("ufw-status", ["numbered"])
    eq("panel-host firewall: a Tailscale remote's sudo_enabled decides its ufw read the same way",
       [a[-1] for a in _phf_ts_argvs],
       [_phf_ts_cmd, _sm_core._R20A_SUDO_C + "sudo bash -c " + _shlex_phf.quote(_phf_ts_cmd)])
finally:
    (_sm_core._run_local, _sm_core._exec_local_argv, _sm_core.get_connection,
     _sm_firewall._annotate_firewall_protection) = _phf_saved[:4]
    (_sm_core.subprocess, _sm_core._collect_capped, _sm_core._resolve_ts_host,
     _sm_core._ssh_mux_opts) = _phf_ts_saved
    _sm_core._HELPER_STATE.clear()
    _sm_core._HELPER_STATE.update(_phf_saved[4])


# ── the REMOTE fail2ban top-IPs report ────────────────────────────────────────────────────────
# The remote twin of system_ops.fail2ban_top_ips. #118 converted the local one; this copy still
# carried the five-stage root pipeline, which is how two copies of one behaviour drift. It shares
# the tally now — and a mutation that skipped the tally entirely left the suite green until this
# test existed, because nothing exercised the remote path end to end.
_orig_rt_rp, _orig_rt_ov = _sm_core.run_privileged, _sm_hosts.remote_fail2ban_overview
try:
    _RAW = "\n".join([
        "2026-09-03 10:00:00 x [sshd] Found 203.0.113.5",
        "2026-09-03 10:00:01 x [sshd] Found 203.0.113.5",
        "2026-09-03 10:00:02 x [sshd] Ban 203.0.113.5",
        "2026-09-03 10:00:03 x [sshd] Found 198.51.100.9",
    ])
    _rt_args = []
    _sm_core.run_privileged = lambda s_, v, a=(), **k: (_rt_args.append((v, list(a))), (_RAW, "", 0))[1]
    _sm_hosts.remote_fail2ban_overview = lambda s_: {"jails": [{"banned_ips": ["203.0.113.5"]}]}
    _rt = _sm_hosts.remote_fail2ban_top_ips(object(), limit=20, days=7)
    _rt_by = {r["ip"]: r for r in _rt}
    check("remote top-IPs: the raw log lines are tallied, not passed through",
          "203.0.113.5" in _rt_by and _rt_by["203.0.113.5"]["attempts"] == 2
          and _rt_by["203.0.113.5"]["bans"] == 1, str(_rt))
    check("remote top-IPs: a second IP is counted separately",
          _rt_by.get("198.51.100.9", {}).get("attempts") == 1, str(_rt))
    check("remote top-IPs: currently-banned IPs are marked from the jail overview",
          _rt_by["203.0.113.5"]["banned_now"] is True
          and _rt_by["198.51.100.9"]["banned_now"] is False, str(_rt))
    check("remote top-IPs: the verb is asked for the log lines, with a bare date as its cutoff",
          _rt_args and _rt_args[0][0] == "f2b-log-lines"
          and _re.fullmatch(r"\d{4}-\d{2}-\d{2}", _rt_args[0][1][0]) is not None,
          str(_rt_args[:1]))
    check("remote top-IPs: that cutoff is one privileged.py would accept",
          _priv.check_args("f2b-log-lines", _rt_args[0][1]) == _rt_args[0][1], str(_rt_args[:1]))
    # The auto-block reconcile's read. A cut read keeps the oldest bytes, and a partial tally
    # undercounts recent offenders — whom the reconcile then RELEASES. Cut, which the remote form
    # answers with rc 3 at the helper's ceiling, must answer None ("unread"), which the reconcile
    # treats as "leave every block where it is". (The exact ceiling, end to end: part16.)
    _ac_line = "2026-09-03 10:00:00 x [sshd] Found 203.0.113.5\n"
    _sm_core.run_privileged = lambda *a, **k: (
        _ac_line * 1000, "f2b-log-lines: the log passed 8323072 bytes; truncated", 3)
    check("remote attempt counts: a log read cut at the ceiling (rc 3) is unread, not a partial tally",
          _sm_hosts.remote_fail2ban_attempt_counts(object(), days=7) is None,
          "a cut read was tallied — the reconcile would release the offenders it undercounts")
    _sm_core.run_privileged = lambda *a, **k: (_RAW, "", 0)
    check("remote attempt counts: (control) an ordinary read is tallied in full",
          _sm_hosts.remote_fail2ban_attempt_counts(object(), days=7)
          == {"203.0.113.5": 2, "198.51.100.9": 1},
          repr(_sm_hosts.remote_fail2ban_attempt_counts(object(), days=7)))
    _sm_core.run_privileged = lambda *a, **k: ("", "SSH command timed out", -1)
    check("remote attempt counts: a failed read is unread too",
          _sm_hosts.remote_fail2ban_attempt_counts(object(), days=7) is None, "")
    # ...and the answer the old LENGTH test got wrong: rc 0 and exactly the ceiling, which the
    # remote form prints (plus awk's closing newline) for a complete log. Anything within 64 KB of
    # the transport's cap was called cut, so this read was None and that host's auto-block held.
    _ac_max = getattr(_priv, "F2B_LOG_MAX_BYTES", _sm_core._MAX_OUTPUT_BYTES - 65536)
    _ac_one = "2026-09-03 10:00:00 x [sshd] Found 203.0.113.5 -"
    _ac_k = _ac_max // (len(_ac_one) + 1)
    _ac_pad = "x" * (_ac_max - _ac_k * (len(_ac_one) + 1) + 1)     # the last line, to the byte
    _ac_exact = [_ac_one] * (_ac_k - 1) + [_ac_one + _ac_pad]
    _sm_core.run_privileged = lambda *a, **k: ("\n".join(_ac_exact) + "\n", "", 0)
    eq("remote attempt counts: an rc-0 answer of exactly the ceiling is tallied in full, not unread",
       (len("\n".join(_ac_exact)), _sm_hosts.remote_fail2ban_attempt_counts(object(), days=7)),
       (_ac_max, {"203.0.113.5": _ac_k}))
finally:
    _sm_core.run_privileged, _sm_hosts.remote_fail2ban_overview = _orig_rt_rp, _orig_rt_ov


# ── the content scan ──────────────────────────────────────────────────────────────────────────
# Was a shell loop over /home that built its inner list by interpolating the game keys, running as
# root. Read-only, but still a composed root command. Exercised against a sandboxed /home holding
# a user with two of the wanted games, one with none of them, one with no serverfiles at all, and
# one whose NAME is not something the panel would ever pass to a verb.
#
# And AS WHOM it looks. As root the probes followed the account's links, so `ln -s /root
# ~/serverfiles` made them an existence oracle over /root; refusing every link instead broke the
# layout operators actually use — serverfiles moved to a bigger disk and linked back — and the
# panel host then called installed content absent: downloaded it again, ran auto-install over it,
# dropped it from the update cron, and reported it removed when nothing was. Now each probe runs in
# a child that has dropped to the account (own groups), following links with that account's access
# only. This suite is not root, so the drop is a stub that RECORDS (to a file — it runs in the
# forked child) and the accounts are a stub passwd mapping every name to this uid; "nodrop" is an
# account whose drop does not take, "rootish" one with uid 0, "ghost" a /home dir with no account.
def _r11d_skip_or_fail(label, exc):
    """An OSError out of a fixture block: a SKIP only when the fixture raised it.

    These blocks wrap their temp-dir setup AND the helper verbs in one `except OSError: skip()`,
    so an OSError the verb under test raised — gzip.BadGzipFile, a FileNotFoundError it no longer
    handles — was reported as an environment gap and the run still exited 0. One that came up
    through the helper's own code is a failure, by name.
    """
    tb, files = exc.__traceback__, set()
    while tb is not None:
        files.add(os.path.realpath(tb.tb_frame.f_code.co_filename))
        tb = tb.tb_next
    if os.path.realpath(_helper_path) in files:
        check("%s: the helper verb under test raised %s instead of answering"
              % (label, type(exc).__name__), False, repr(exc))
    else:
        skip(label, exc)


try:
    _scanroot = _tempfile.mkdtemp(prefix="panel-scan-")
    _scandisk = _tempfile.mkdtemp(prefix="panel-scan-disk-")
    for _d in ("srcds/serverfiles/cstrike", "srcds/serverfiles/hl2",
               "gmodserver/serverfiles/tf2", "nothing", "bad;name/serverfiles/cstrike", "moved",
               "locked", "ghost/serverfiles/cstrike", "nodrop/serverfiles/cstrike",
               "rootish/serverfiles/cstrike"):
        os.makedirs(os.path.join(_scanroot, _d), exist_ok=True)
    os.makedirs(os.path.join(_scandisk, "css", "cstrike"))
    os.makedirs(os.path.join(_scandisk, "shut", "sf", "cstrike"))
    # The operator's layout: serverfiles on another disk, linked back into the home.
    os.symlink(os.path.join(_scandisk, "css"), os.path.join(_scanroot, "moved", "serverfiles"))
    # A link to somewhere the account cannot look: it must learn nothing it could not itself.
    os.symlink(os.path.join(_scandisk, "shut", "sf"), os.path.join(_scanroot, "locked", "serverfiles"))
    os.chmod(os.path.join(_scandisk, "shut"), 0)
    for _sn, _sm in (("srcds/cssserver", 0o755), ("srcds/notexec", 0o644),
                     ("nodrop/cssserver", 0o755)):
        with open(os.path.join(_scanroot, _sn), "w") as _fh:
            _fh.write("#!/bin/sh\n")
        os.chmod(os.path.join(_scanroot, _sn), _sm)
    os.symlink(os.path.join(_scanroot, "srcds", "cssserver"),
               os.path.join(_scanroot, "moved", "cssserver"))
    _spec_s = _ilu.spec_from_loader("ph_scan", _machinery.SourceFileLoader("ph_scan", _helper_path))
    _hs = _ilu.module_from_spec(_spec_s)
    _spec_s.loader.exec_module(_hs)
    _hs.HOME_ROOT = _scanroot
    _hs.home_of = lambda u, _r=_scanroot: _r + "/" + _hs.v_username(u)
    import pwd as _pwd_s
    import types as _types_s
    _s_me = _pwd_s.getpwuid(os.getuid())

    def _s_getpwnam(name):
        if name == "ghost" or name not in ("srcds", "gmodserver", "nothing", "moved", "locked",
                                            "nodrop", "rootish"):
            raise KeyError(name)
        return _pwd_s.struct_passwd((name, "x", 0 if name == "rootish" else _s_me.pw_uid,
                                     _s_me.pw_gid, "", os.path.join(_scanroot, name), "/bin/sh"))

    _hs.pwd = _types_s.SimpleNamespace(getpwnam=_s_getpwnam)
    _s_droplog = os.path.join(_scandisk, "drops")

    def _s_drop(pw, own_groups=False):
        with open(_s_droplog, "a") as _fh:
            _fh.write("%s:%s\n" % (pw.pw_name, own_groups))
        return pw.pw_name != "nodrop"

    _hs._drop_to = _s_drop
    import io as _io_s
    _sbuf = _io_s.StringIO()
    _ssave = sys.stdout
    sys.stdout = _sbuf
    try:
        _hs.do_content_scan(["cstrike", "hl2"], None)
    finally:
        sys.stdout = _ssave
    _hits = sorted(ln for ln in _sbuf.getvalue().splitlines() if ln)
    _s_drops = sorted(open(_s_droplog).read().split()) if os.path.exists(_s_droplog) else []
    eq("content scan: reports every wanted game a user actually has",
       [h for h in _hits if h.startswith("HIT|srcds|")], ["HIT|srcds|cstrike", "HIT|srcds|hl2"])
    check("content scan: a user with serverfiles but none of the wanted games is not reported",
          not any("gmodserver" in h for h in _hits), str(_hits))
    check("content scan: a user with no serverfiles at all is not reported",
          not any("nothing" in h for h in _hits), str(_hits))
    check("content scan: a /home entry whose NAME the panel would never use is skipped",
          not any("bad" in h for h in _hits), str(_hits))
    check("content scan: serverfiles moved to another disk and linked back is found (as on a remote)",
          "HIT|moved|cstrike" in _hits, str(_hits))
    # As root the stubbed drop does not really drop, so the probe reads the 0-mode directory and the
    # property cannot be observed: a SKIP there, not a PASS line claiming a check that did not run.
    _cs_unobservable = "the stubbed drop does not drop privilege under euid 0"
    if os.geteuid() == 0:
        skip("content scan: a link to where the account cannot look reports nothing",
             _cs_unobservable)
    else:
        check("content scan: a link to where the account cannot look reports nothing",
              not any(h.startswith("HIT|locked|") for h in _hits), str(_hits))
    check("content scan: a /home dir with no account, a uid-0 account, or a drop that did not take "
          "is not reported", not any(h.split("|")[1] in ("ghost", "rootish", "nodrop")
                                     for h in _hits), str(_hits))
    check("content scan: every user is looked at AS that user, with its own groups, and only them",
          _s_drops == sorted("%s:True" % _u for _u in ("srcds", "gmodserver", "nothing", "moved",
                                                        "locked", "nodrop")), repr(_s_drops))
    if os.path.exists(_s_droplog):
        os.remove(_s_droplog)
    _cp_got = tuple(_hs.do_content_game_present([_u, _g], None) for _u, _g in (
        ("srcds", "cstrike"), ("moved", "cstrike"), ("gmodserver", "hl2"), ("locked", "cstrike"),
        ("ghost", "cstrike"), ("nodrop", "cstrike"), ("rootish", "cstrike")))
    check("content-game-present: present, present through the account's own link, absent, absent "
          "with no account; 2 (unknown) when it cannot be asked",
          _cp_got[:3] + _cp_got[4:] == (0, 0, 1, 1, 2, 2), repr(_cp_got))
    if os.geteuid() == 0:
        skip("content-game-present: absent past a place the account cannot look", _cs_unobservable)
    else:
        check("content-game-present: absent past a place the account cannot look",
              _cp_got[3] == 1, repr(_cp_got))
    _cs_got = tuple(_hs.do_content_script_present([_u, _sc], None) for _u, _sc in (
        ("srcds", "cssserver"), ("moved", "cssserver"), ("srcds", "notexec"), ("nodrop", "cssserver")))
    check("content-script-present: an executable is present, directly or through the account's own "
          "link; one with no execute bit is not; 2 when the account cannot be asked",
          _cs_got == (0, 0, 1, 2), repr(_cs_got))
    _s_drops = sorted(set(open(_s_droplog).read().split())) if os.path.exists(_s_droplog) else []
    check("content-game-present / -script-present: asked as the named account, never as root",
          _s_drops == sorted("%s:True" % _u for _u in ("srcds", "moved", "gmodserver", "locked",
                                                        "nodrop")), repr(_s_drops))
    # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions -- 0o700: owner-only, in this test's temp dir
    os.chmod(os.path.join(_scandisk, "shut"), 0o700)
    _shutil.rmtree(_scanroot, ignore_errors=True)
    _shutil.rmtree(_scandisk, ignore_errors=True)
except OSError as _e:
    _r11d_skip_or_fail("content scan", _e)


# ── the detached OS-update runner ─────────────────────────────────────────────────────────────
# Was `setsid bash -c '<seven statements>' </dev/null >/dev/null 2>&1 &`. Exercised for real
# against a sandboxed log and a FAKE apt-get, so the suite cannot upgrade the machine it runs on.
#
# Run in a SUBPROCESS, and that is not tidiness. do_os_update_run ends its grandchild with
# os._exit(): if the fork ever goes missing, that _exit runs in the CALLER's process — which, in
# process, means this suite terminates mid-run with status 0. No failures printed, no summary, a
# green exit code. A mutation that removed the fork did exactly that and "passed". Out of process,
# the same mutation shows up as missing output and a wrong elapsed time.
_ho_done_marker = _helper.OS_UPDATE_DONE
_osu = None
try:
    _osu = _tempfile.mkdtemp(prefix="panel-osupd-")
except OSError as _e:
    skip("os update: detached runner", _e)
if _osu:
    _fake_apt = os.path.join(_osu, "fake-apt")
    open(_fake_apt, "w").write("#!/bin/sh\necho \"fake apt: $*\"\n"
                               "case \"$*\" in *full-upgrade*) exit 7 ;; esac\nexit 0\n")
    # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions -- a stand-in program in this test's temp dir
    os.chmod(_fake_apt, 0o755)  # nosec B103 - a stand-in program in this test's temp dir
    _oslog = os.path.join(_osu, "os-update.log")
    _osprobe = (
        "import importlib.util as u, importlib.machinery as m, time, sys;"
        "s=u.spec_from_loader('p', m.SourceFileLoader('p', %r));"
        "mod=u.module_from_spec(s); s.loader.exec_module(mod);"
        "mod.OS_UPDATE_LOG=%r; mod.resolve=lambda p, f=%r: f;"
        # The detached runner is the no-systemd path; part31 drives the transient-unit one.
        "mod.SYSTEMD_BOOTED_DIR='/nonexistent-systemd-dir';"
        "t=time.time(); mod.do_os_update_run([], None);"
        "sys.stderr.write('ELAPSED=%%.2f' %% (time.time()-t))"
        % (_helper_path, _oslog, _fake_apt)
    )
    _osr = _sp.run([sys.executable, "-c", _osprobe], capture_output=True, text=True, timeout=90)
    _osparts = _osr.stderr.rsplit("ELAPSED=", 1)
    _oselapsed = float(_osparts[1]) if len(_osparts) == 2 else 99.0
    check("os update: the call returns at once — the UI polls the log, it does not wait",
          _oselapsed < 1.0, "%.2f (stderr=%r)" % (_oselapsed, _osr.stderr[-60:]))
    check("os update: it reports that the job launched, and RETURNS to its caller",
          _priv.OS_UPDATE_STARTED in _osr.stdout and len(_osparts) == 2,
          "stdout=%r stderr=%r" % (_osr.stdout[-40:], _osr.stderr[-40:]))
    _osdeadline = _time.time() + 15
    _olog = ""
    while _time.time() < _osdeadline:
        try:
            _olog = open(_oslog).read()
            if _ho_done_marker in _olog:
                break
        except OSError:
            pass  # not written yet: poll again
        _time.sleep(0.2)
    check("os update: the log opens with a dated header", _olog.startswith("=== OS update started"),
          _olog[:60])
    check("os update: apt update, full-upgrade and autoremove all ran",
          "fake apt: update" in _olog and "full-upgrade" in _olog and "autoremove" in _olog, _olog)
    # Never forced (owner, 2026-10-16: "respect deferred updates"): the phasing is the safety
    # net, and the OS Updates card lists what it holds back apart instead (part100).
    check("os update: Ubuntu's phased updates are not forced",
          "Always-Include-Phased-Updates" not in _olog and "full-upgrade" in _olog, _olog)
    check("os update: a config file the operator edited is kept",
          "--force-confold" in _olog and "--force-confdef" in _olog, _olog)
    check("os update: the sentinel carries the REAL exit code, not a fixed one",
          (_ho_done_marker + "7") in _olog, _olog[-80:])
    check("os update: the writer and the reader agree on the sentinel",
          _helper.OS_UPDATE_DONE == _priv.OS_UPDATE_DONE == _sm_hosts._OS_UPDATE_DONE)

    # A job that dies before writing its own sentinel must still write one. Without it the UI's
    # popup polls forever, which looks exactly like "the update is taking a long time". Provoked
    # by making apt unresolvable, so the run fails at its first step.
    _osfail = os.path.join(_osu, "failed.log")
    _osfprobe = (
        "import importlib.util as u, importlib.machinery as m;"
        "s=u.spec_from_loader('p', m.SourceFileLoader('p', %r));"
        "mod=u.module_from_spec(s); s.loader.exec_module(mod);"
        "mod.OS_UPDATE_LOG=%r; mod.SYSTEMD_BOOTED_DIR='/nonexistent-systemd-dir';"
        "mod.resolve=lambda p: (_ for _ in ()).throw(FileNotFoundError('apt-get'));"
        "mod.do_os_update_run([], None)" % (_helper_path, _osfail)
    )
    _osfr = _sp.run([sys.executable, "-c", _osfprobe], capture_output=True, text=True, timeout=60)
    check("os update: a job that cannot start still reports STARTED to its caller",
          _priv.OS_UPDATE_STARTED in _osfr.stdout, repr(_osfr.stdout))
    _osfdeadline = _time.time() + 10
    _osftxt = ""
    while _time.time() < _osfdeadline:
        try:
            _osftxt = open(_osfail).read()
            if _ho_done_marker in _osftxt:
                break
        except OSError:
            pass  # not written yet: poll again
        _time.sleep(0.2)
    check("os update: and it writes a FAILURE sentinel, so the popup stops waiting",
          (_ho_done_marker + "-1") in _osftxt, repr(_osftxt))
    _shutil.rmtree(_osu, ignore_errors=True)


# ── cron run times, read from cron's own journal ──────────────────────────────────────────────
# Was `journalctl _COMM=cron … | grep -F '(<user>) CMD ' | tail -n 800` — the user name went into a
# grep pattern running as root. The verb reads the window; the filtering is Python. The per-user
# filter is the part that matters: without it one game user's cron history is attributed to
# another, and a mutation that dropped it left the suite green until this test existed.
_CRON_JOURNAL = "\n".join([
    "1788000000 host CRON[1]: (codserver) CMD (/home/codserver/codserver monitor)",
    "1788000060 host CRON[2]: (gmodserver) CMD (/home/gmodserver/gmodserver update)",
    "1788000120 host CRON[3]: (codserver) CMD (/home/codserver/codserver update-lgsm)",
    "1788000180 host CRON[4]: (codserver) CMD (/home/codserver/codserver monitor)",
    "not-an-epoch host CRON[5]: (codserver) CMD (/home/codserver/codserver bogus)",
])
_orig_cron_rp = _sm_core.run_privileged
try:
    _sm_core.run_privileged = lambda s_, v, a=(), **k: (_CRON_JOURNAL, "", 0)
    _times = _sm_cron._read_cron_run_times(object(), "codserver")
    check("cron times: only THIS user's lines are counted",
          "/home/gmodserver/gmodserver update" not in _times, str(sorted(_times)))
    check("cron times: this user's commands are all present",
          "/home/codserver/codserver monitor" in _times
          and "/home/codserver/codserver update-lgsm" in _times, str(sorted(_times)))
    check("cron times: a repeated command keeps the LATEST run",
          _times.get("/home/codserver/codserver monitor") == 1788000180,
          str(_times.get("/home/codserver/codserver monitor")))
    check("cron times: a line whose first field is not an epoch is skipped",
          "/home/codserver/codserver bogus" not in _times, str(sorted(_times)))
    _sm_core.run_privileged = lambda s_, v, a=(), **k: ("", "", 0)
    eq("cron times: no journal output is no times",
       _sm_cron._read_cron_run_times(object(), "codserver"), {})
finally:
    _sm_core.run_privileged = _orig_cron_rp


# ── sshd hardening, and the swap file's precedence bug ────────────────────────────────────────
# The hardening was four `sed -i 's/^#\?Key.*/Key value/'` substitutions joined with ';' in one
# root shell. Exercised here against a real sshd_config: a commented directive, an already-set one,
# and one that is absent entirely.
try:
    _hdir = _tempfile.mkdtemp(prefix="panel-sshd-cfg-")
    _spec_h2 = _ilu.spec_from_loader("ph_hard", _machinery.SourceFileLoader("ph_hard", _helper_path))
    _hh = _ilu.module_from_spec(_spec_h2)
    _spec_h2.loader.exec_module(_hh)
    _hh.SSHD_CONFIG = os.path.join(_hdir, "sshd_config")
    # The drop-in too, from the first call: left at the real /etc/ssh/sshd_config.d/ path until the
    # Include checks below, a regression reading every sshd_config as Include-style would have
    # written the machine's own drop-in (as root on CI) from these first calls.
    _hh.SSHD_HARDENING_DROPIN = os.path.join(_hdir, "sshd_config.d", "00-panel-first-calls.conf")
    open(_hh.SSHD_CONFIG, "w").write(
        "# a comment\n#ClientAliveInterval 120\nClientAliveCountMax 9\nPort 22\n")
    os.chmod(_hh.SSHD_CONFIG, 0o600)
    # The verb reads `sshd -T` back after the write. Stand that in: this runs on a developer box
    # with no root and possibly no sshd, and the read-back gets its own checks below.
    _hh_eff = {"ClientAliveInterval": "300", "ClientAliveCountMax": "2",
               "PermitRootLogin": "prohibit-password"}
    _hh._sshd_effective_value = lambda key: _hh_eff.get(key)
    _hh.do_sshd_set_directive(["ClientAliveInterval", "300"], None)
    _hh.do_sshd_set_directive(["ClientAliveCountMax", "2"], None)
    _hh.do_sshd_set_directive(["PermitRootLogin", "prohibit-password"], None)
    _cfg = open(_hh.SSHD_CONFIG).read()
    check("sshd hardening: a COMMENTED directive is replaced, not duplicated",
          "ClientAliveInterval 300" in _cfg and "#ClientAliveInterval" not in _cfg, _cfg)
    check("sshd hardening: an already-set directive is replaced in place",
          "ClientAliveCountMax 2" in _cfg and "ClientAliveCountMax 9" not in _cfg, _cfg)
    check("sshd hardening: a directive that was ABSENT is appended",
          "PermitRootLogin prohibit-password" in _cfg, _cfg)
    check("sshd hardening: unrelated lines are left alone", "Port 22" in _cfg, _cfg)
    check("sshd hardening: the file keeps the mode it had",
          _stat.S_IMODE(os.stat(_hh.SSHD_CONFIG).st_mode) == 0o600)
    check("sshd hardening: ...and an sshd_config with no Include gets no drop-in",
          not os.path.lexists(_hh.SSHD_HARDENING_DROPIN), _hh.SSHD_HARDENING_DROPIN)

    # ── the WRITE is not the measurement; sshd -T is ───────────────────────────────────────────
    # sshd_config(5): "for each keyword, the first obtained value will be used". Ubuntu 22.04/24.04
    # make `Include /etc/ssh/sshd_config.d/*.conf` the first directive of sshd_config, and cloud
    # images put PasswordAuthentication in 50-cloud-init.conf — so everything this verb wrote into
    # sshd_config lost, and the verb returned 0 because the WRITE had succeeded. Bootstrap logged
    # "Hardening SSH configuration" on a host whose password login was still open to the internet,
    # and then rate-limited port 22 as though that were the remaining exposure.
    _hh_eff["PasswordAuthentication"] = "yes"          # what the distro drop-in still wins with
    _rc_over = _hh.do_sshd_set_directive(["PasswordAuthentication", "no"], None)
    check("sshd hardening: a directive another file overrides is NOT reported as applied",
          _rc_over != 0, "rc=%s" % _rc_over)
    # Positive control: the verb must still succeed when the value really did take effect, or the
    # check above would pass with the whole write removed.
    _hh_eff["PasswordAuthentication"] = "no"
    _rc_ok = _hh.do_sshd_set_directive(["PasswordAuthentication", "no"], None)
    check("sshd hardening: ...and one that really did take effect still reports success",
          _rc_ok == 0, "rc=%s" % _rc_ok)
    # A failed read is not a fact either way: "could not check" must not read as either answer.
    _hh._sshd_effective_value = lambda key: None
    _rc_unread = _hh.do_sshd_set_directive(["PasswordAuthentication", "no"], None)
    check("sshd hardening: an unreadable sshd -T is neither 'applied' nor 'overridden'",
          _rc_unread not in (0, _rc_over), "rc=%s, overridden is %s" % (_rc_unread, _rc_over))
    _hh._sshd_effective_value = lambda key: _hh_eff.get(key)

    # ...and the hardening has to land where sshd obtains it FIRST — a 00- drop-in, ahead of the
    # distro's 50-cloud-init.conf. Later files lose, so a 99- name would not have fixed this.
    _hh.SSHD_HARDENING_DROPIN = os.path.join(_hdir, "sshd_config.d", "00-panel-hardening.conf")
    open(_hh.SSHD_CONFIG, "w").write(
        "Include /etc/ssh/sshd_config.d/*.conf\n#PasswordAuthentication yes\nPort 22\n")
    _hh.do_sshd_set_directive(["PasswordAuthentication", "no"], None)
    _hh_drop = (open(_hh.SSHD_HARDENING_DROPIN).read()
                if os.path.exists(_hh.SSHD_HARDENING_DROPIN) else "")
    check("sshd hardening: an Include-style sshd_config also gets the panel's own drop-in",
          "PasswordAuthentication no" in _hh_drop, repr(_hh_drop))
    check("sshd hardening: ...whose name sorts BEFORE the distro's 50-cloud-init.conf",
          os.path.basename(_hh.SSHD_HARDENING_DROPIN) < "50-cloud-init.conf",
          os.path.basename(_hh.SSHD_HARDENING_DROPIN))
    # Setting a second directive keeps the first: a read-modify-write, not an append that leaves
    # a dead duplicate line behind it.
    _hh_eff["PermitRootLogin"] = "no"
    _hh.do_sshd_set_directive(["PermitRootLogin", "no"], None)
    _hh_drop2 = open(_hh.SSHD_HARDENING_DROPIN).read()
    check("sshd hardening: a second directive joins the drop-in without dropping the first",
          "PermitRootLogin no" in _hh_drop2 and "PasswordAuthentication no" in _hh_drop2
          and _hh_drop2.count("PasswordAuthentication") == 1, repr(_hh_drop2))
    # The other direction: a host that does NOT Include sshd_config.d (Debian 11, the RHEL family)
    # must not be left an inert file that looks like hardening and is read by nothing.
    _hh.SSHD_HARDENING_DROPIN = os.path.join(_hdir, "sshd_config.d", "00-panel-unused.conf")
    open(_hh.SSHD_CONFIG, "w").write("#PasswordAuthentication yes\nPort 22\n")
    _hh.do_sshd_set_directive(["PasswordAuthentication", "no"], None)
    check("sshd hardening: a host with no Include gets no inert drop-in",
          not os.path.exists(_hh.SSHD_HARDENING_DROPIN),
          "wrote a drop-in into a directory sshd never reads")
    check("sshd hardening: ...and that host is still hardened in sshd_config itself",
          "PasswordAuthentication no" in open(_hh.SSHD_CONFIG).read())
    _shutil.rmtree(_hdir, ignore_errors=True)
except OSError as _e:
    _r11d_skip_or_fail("sshd hardening", _e)

# The swap shell form had a precedence bug. `a && b && c && grep -q … || echo … >> /etc/fstab`
# parses as `((a && b) && c && grep) || echo`, so the fstab line was appended whenever ANY step
# failed — a host that ran out of space in fallocate still got a swap entry pointing at a file that
# was never formatted. The Python version appends only when the swap is really on and the line is
# absent, so that is what is asserted.
check("swap: the shell form's `a && b || c` appends on ANY failure, not just the grep",
      _sp.run(["bash", "-c", "false && true && grep -q x /dev/null || echo APPENDED"],
              capture_output=True, text=True).stdout.strip() == "APPENDED")
check("swap: the braced form the remote rendering uses does not",
      _sp.run(["bash", "-c", "false && true && { grep -q x /dev/null || echo APPENDED; }"],
              capture_output=True, text=True).stdout.strip() == "")
check("swap: the remote rendering is the braced form",
      "{ grep -q" in _priv.remote_command("create-swapfile", []),
      _priv.remote_command("create-swapfile", []))


# ── the fail2ban top-IPs pipeline ─────────────────────────────────────────────────────────────
# Was five stages — zcat | awk (date filter) | grep | awk (tally) | sort | head — running as root,
# with the cutoff date and the row limit interpolated into it. The verb now does the READ half only
# (fixed glob, gzip handled in Python) and the tally is _tally_f2b_lines. These assert the Python
# reproduces what the awk produced, because "it looks equivalent" is how a rewrite loses a case.
from panel.ops import system_ops as _so_f2b
_F2B_LINES = "\n".join([
    "2026-09-03 10:00:00 x [sshd] Found 203.0.113.5",
    "2026-09-03 10:00:01 x [sshd] Found 203.0.113.5",
    "2026-09-03 10:00:02 x [sshd] Ban 203.0.113.5",
    "2026-09-03 10:00:03 x [linuxgsm-panel] Found 203.0.113.5",
    "2026-09-03 10:00:04 x [sshd] Found 198.51.100.9",
    "2026-09-03 10:00:05 x [sshd] Ban 2001:db8::1",
    "2026-09-03 10:00:06 x [sshd] Unban 203.0.113.5",
])
_tallied = _so_f2b._tally_f2b_lines(_F2B_LINES, 20)
_trows = _so_f2b._parse_top_ips(_tallied, set(), {})
_by_ip = {r["ip"]: r for r in _trows}
check("f2b top-IPs: Found and Ban are counted separately, per IP",
      _by_ip["203.0.113.5"]["attempts"] == 3 and _by_ip["203.0.113.5"]["bans"] == 1, _tallied)
check("f2b top-IPs: an IP seen in two jails lists both, once each",
      _by_ip["203.0.113.5"]["jails"] == ["sshd", "linuxgsm-panel"], str(_by_ip["203.0.113.5"]))
check("f2b top-IPs: an Unban line is not an event", "Unban" not in _tallied)
check("f2b top-IPs: an IPv6 address survives the parse", "2001:db8::1" in _by_ip)
check("f2b top-IPs: ranked by attempts, most first",
      [r["ip"] for r in _trows][0] == "203.0.113.5", str([r["ip"] for r in _trows]))
check("f2b top-IPs: the limit is honoured",
      len(_so_f2b._tally_f2b_lines(_F2B_LINES, 1).splitlines()) == 1)
eq("f2b top-IPs: no input is no rows", _so_f2b._tally_f2b_lines("", 20), "")
eq("f2b top-IPs: lines that are not events are no rows",
   _so_f2b._tally_f2b_lines("nothing to see here\n", 20), "")

# The read half, over a real plain log AND a real gzipped rotation.
try:
    _logdir = _tempfile.mkdtemp(prefix="panel-f2b-")
    open(os.path.join(_logdir, "fail2ban.log"), "w").write(
        "2026-09-03 10:00:00 x [sshd] Found 203.0.113.5\n"
        "2026-09-01 09:00:00 x [sshd] Found 198.51.100.9\n")     # before the cutoff
    import gzip as _gzip_t
    with _gzip_t.open(os.path.join(_logdir, "fail2ban.log.2.gz"), "wt") as _gf:
        _gf.write("2026-09-04 11:00:00 x [sshd] Ban 203.0.113.5\n"
                  "2026-09-03 08:00:00 x [sshd] Unban 203.0.113.5\n")
    _spec_l = _ilu.spec_from_loader("ph_logs", _machinery.SourceFileLoader("ph_logs", _helper_path))
    _hl = _ilu.module_from_spec(_spec_l)
    _spec_l.loader.exec_module(_hl)
    _hl.F2B_LOG_GLOB = os.path.join(_logdir, "fail2ban.log*")
    import io as _io_t
    _buf = _io_t.StringIO()
    _stdout_save = sys.stdout
    sys.stdout = _buf
    try:
        _hl.do_f2b_log_lines(["2026-09-02"], None)
    finally:
        sys.stdout = _stdout_save
    _got = [ln for ln in _buf.getvalue().splitlines() if ln]
    check("f2b log read: the plain log is read", any("Found 203.0.113.5" in ln for ln in _got), str(_got))
    check("f2b log read: a GZIPPED rotation is read too — zcat's job, done in Python",
          any("Ban 203.0.113.5" in ln for ln in _got), str(_got))
    check("f2b log read: a line before the cutoff is dropped",
          not any("198.51.100.9" in ln for ln in _got), str(_got))
    check("f2b log read: a line that is not a Ban/Found is dropped",
          not any("Unban" in ln for ln in _got), str(_got))

    # ── a file it COULD NOT READ is not a file with nothing in it ─────────────────────────────
    # This was a bare `except OSError: continue`, so a permission error or a corrupt .gz
    # (gzip.BadGzipFile is an OSError) silently shrank the tally and still returned 0. Both
    # callers — system_ops.fail2ban_top_ips and hosts.remote_fail2ban_top_ips — answer None on a
    # non-zero rc precisely so an unreadable log cannot pass for a quiet one, and returning 0
    # defeated that guard from the inside. A vanished rotation stays benign: logrotate really does
    # remove files mid-read, and that one is a smaller TRUE answer.
    _corrupt = os.path.join(_logdir, "fail2ban.log.3.gz")
    with open(_corrupt, "wb") as _cf:
        _cf.write(b"this is not gzip data at all")
    _buf2 = _io_t.StringIO()
    _stdout_save = sys.stdout
    sys.stdout = _buf2
    try:
        _rc_corrupt = _hl.do_f2b_log_lines(["2026-09-02"], None)
    finally:
        sys.stdout = _stdout_save
    check("f2b log read: a CORRUPT rotation fails the verb instead of shrinking the tally",
          _rc_corrupt != 0, "rc=%r with output %r" % (_rc_corrupt, _buf2.getvalue()[:120]))
    os.remove(_corrupt)
    # ...and a rotation that vanishes mid-read is still the benign case it was written for.
    _vanished = os.path.join(_logdir, "fail2ban.log.4")
    open(_vanished, "w", encoding="utf-8").close()
    # `open` is a BUILTIN, not an attribute of the module — reading _hl.open raises. Assigning it
    # does work, because a module global shadows the builtin for code inside that module, so set it
    # from the real builtin and delete it again afterwards.
    _real_open = open

    def _open_but_gone(path, *a, **k):
        if path == _vanished:
            raise FileNotFoundError(2, "No such file or directory", path)
        return _real_open(path, *a, **k)

    _hl.open = _open_but_gone
    _buf3 = _io_t.StringIO()
    _stdout_save = sys.stdout
    sys.stdout = _buf3
    try:
        _rc_gone = _hl.do_f2b_log_lines(["2026-09-02"], None)
    finally:
        sys.stdout = _stdout_save
        del _hl.open          # restore the builtin lookup, don't leave a module global behind
    check("f2b log read: a rotation that VANISHED mid-read is still benign (rc 0)",
          _rc_gone == 0 and "Found 203.0.113.5" in _buf3.getvalue(),
          "rc=%r" % (_rc_gone,))
    os.remove(_vanished)
    _shutil.rmtree(_logdir, ignore_errors=True)
except OSError as _e:
    _r11d_skip_or_fail("f2b log read", _e)


# ── isdigit() is not "int() will accept this" ─────────────────────────────────────────────────
# Fuzzing found this, in _parse_top_ips: `int(parts[0]) if parts[0].isdigit() else 0` raised
# ValueError on "¹". str.isdigit() is True for Unicode No characters — superscripts — while int()
# only accepts Nd. So the guard passed and the conversion blew up, one line later.
#
# It was never one site. The same `.isdigit()` immediately before `int()` appeared 35 times across
# app, auth, manage, system_ops and ssh_manager, including two reachable from data the panel reads
# off a game server (a queryport from its config, a player count from command output) and two in
# the Flask-Login user loader. isdecimal() is exactly the predicate that was wanted: True iff every
# character is Nd, which is precisely what int() accepts.
check("unicode: isdigit() accepts a superscript, isdecimal() does not — that gap IS the bug",
      "\u00b9".isdigit() and not "\u00b9".isdecimal())
_int_raised = False
try:
    int("\u00b9")
except ValueError:
    _int_raised = True
check("unicode: int() rejects it, so isdecimal() is the guard that matches int()", _int_raised)
check("unicode: isdecimal() still accepts a non-ASCII DECIMAL digit, so nothing legitimate is lost",
      "٥".isdecimal() and int("٥") == 5)

# No module may guard an int() with isdigit() again. EVERY module: this read a fixed list of 14,
# and 13 sites had grown back outside it (routes, the debug report, the root helper — whose
# `#<gid>` sudoers parse raised on "#¹"). Every panel module, the root scripts, tools/*.py and the
# extensionless helper, as the `$`-anchor sweep reads them.
# Read by TOKENS, not by `line.split("#")`: that took the first "#" on a line for a comment, so
# `item.startswith("#") and item[1:].isdigit()` — a "#" STRING before the call — was cut there and
# never read. That is how the helper's `#<uid>` guard grew back unseen in the sweep that removed
# every other one. A comment or a string that mentions the call is not one.
# Read as the AST's `.isdigit` attributes, called or not: the tokens read only `.isdigit` followed by
# `(`, so `all(map(str.isdigit, parts))`, `filter(str.isdigit, s)` and `f = s.isdigit; f()` ahead
# of an int() passed (review 1012a). A comment or a string holds no Attribute node.
def _isdigit_calls(text):
    """Line numbers of every `.isdigit` use, called or passed, in Python source `text`."""
    return sorted(_n.lineno for _n in _ast_scan.walk(_ast_scan.parse(text))
                  if isinstance(_n, _ast_scan.Attribute) and _n.attr == "isdigit")


check("unicode: the .isdigit() sweep reads a call that follows a \"#\" string on its line, and "
      "not one that is only named in a comment or a string",
      _isdigit_calls('ok = item.startswith("#") and item[1:].isdigit()\n'
                     'x = 1  # never s.isdigit()\ny = ".isdigit()"\n') == [1],
      repr(_isdigit_calls('ok = item.startswith("#") and item[1:].isdigit()\n')))
_isdigit_users, _isdigit_read = [], 0
_isdigit_files = (sorted(glob.glob(os.path.join(_root, "panel", "**", "*.py"), recursive=True))
                  + sorted(glob.glob(os.path.join(_root, "*.py")))
                  + sorted(glob.glob(os.path.join(_root, "tools", "**", "*.py"), recursive=True))
                  + [os.path.join(_root, "tools", "panel-helper")])
for _fp2 in _isdigit_files:
    if "node_modules" in _fp2:
        continue
    _isdigit_read += 1
    with open(_fp2, encoding="utf-8") as _isd_fh:
        for _i in _isdigit_calls(_isd_fh.read()):
            _isdigit_users.append("%s:%d" % (os.path.relpath(_fp2, _root), _i))
check("unicode: no module uses .isdigit() — isdecimal() is the one that matches int()",
      _isdigit_read >= 100 and not _isdigit_users,
      "%d files read; %s" % (_isdigit_read, ", ".join(_isdigit_users[:4])))
_isd_ctl = _isdigit_calls(
    'ok = all(map(str.isdigit, parts))\nd = "".join(filter(str.isdigit, s))\n'
    'f = s.isdigit\nn = int(s) if f() else 0\ny = "str.isdigit"  # str.isdigit\n')
check("unicode: ...and so is one passed rather than called: map(str.isdigit, …), filter(str.isdigit, …) "
      "and a bound `f = s.isdigit` (control)", _isd_ctl == [1, 2, 3], repr(_isd_ctl))

# The crashing input itself, replayed.
from panel.ops import system_ops as _so_top
_CRASH = "¹\t²\t203.0.113.5\tsshd\n5\t2\t198.51.100.9\tsshd,panel\n"
try:
    _rows = _so_top._parse_top_ips(_CRASH, set(), {})
    check("fail2ban top-IPs: the fuzz crash input parses instead of raising",
          len(_rows) == 2 and _rows[0]["attempts"] == 0 and _rows[1]["attempts"] == 5,
          str(_rows))
except Exception as _e:
    check("fail2ban top-IPs: the fuzz crash input parses instead of raising", False, repr(_e))


# ── The escalation census: a ratchet, and a correction ────────────────────────────────────────
# I reported the conversion's progress for four PRs as "113 sites -> N" while counting only ONE of
# the two ways the panel escalates on its own host. run_command(..., sudo=True) is the obvious one.
# _sudo_sh() is the other: it builds `sudo bash -c '<pipeline>'` itself and then passes sudo=False,
# so it is invisible to a search for sudo=True — and there were 18 of them the whole time.
#
# This counts both, and ratchets: the ceilings below may be lowered as call sites convert, never
# raised. A new escalation written as a shell string fails this test instead of going unnoticed.
import ast as _ast

# EVERY panel module and root script, not a hand-kept list: a list of nine names missed
# host_reboot's escalation probe (#399) for a release, so the "tight" ceiling and SECURITY.md both
# stated 2 while there were 3 (review 1011e) — the same fixed-list shape the isdigit gate dropped.
_ESCALATION_PATHS = (sorted(glob.glob(os.path.join(_root, "panel", "**", "*.py"), recursive=True))
                     + sorted(glob.glob(os.path.join(_root, "*.py"))))
_CEILING = {"sudo=True": 3, "_sudo_sh": 0}   # measured at the time of writing; lower only

def _is_dispatch(call):
    """True when this escalation is NOT a call site composing a shell string.

    Two shapes qualify. run_privileged() itself takes a `sudo` keyword — passing it explicitly is
    still a VERB call, not a shell string, and counting those overstated the work by one until it
    was noticed. And run_privileged / write_root_file / _run_verb each end in a
    run_command/_run_local/_run with sudo=True, passing a command built by privileged.py.

    run_privileged(), write_root_file() and _run_verb() each end in a run_command/_run_local/_run
    with sudo=True, passing a command built by privileged.py. Counting those as "call sites still
    composing a shell string" overstates the work left by four — the number below is quoted in
    SECURITY.md, so it should mean what it says."""
    if getattr(call.func, "attr", getattr(call.func, "id", "")) in ("run_privileged", "_run_verb"):
        return True                       # a verb call, however it spells its sudo argument
    return any(_renders_verb(node) for arg in list(call.args) + [k.value for k in call.keywords]
               for node in _ast.walk(arg))


# The privileged table's renderers, by the module name callers import them as: privileged (`_priv`), and
# privileged_websites (`_pws`), the website half of the same table that privileged.py merges in (a managed host's
# website verb through its helper, the host check and the placing of that helper).
_VERB_RENDERERS = {"_priv": ("remote_command", "remote_write_command", "remote_content_cron_command",
                             "remote_root_crontab_write_command"),
                   "_pws": ("remote_verb_command", "remote_probe_sh", "remote_place_sh")}


def _renders_verb(node):
    """Whether `node` is a call of one of the privileged table's renderers (_VERB_RENDERERS)."""
    return (isinstance(node, _ast.Call) and isinstance(node.func, _ast.Attribute)
            and node.func.attr in _VERB_RENDERERS.get(getattr(node.func.value, "id", ""), ()))


_census = {"sudo=True": 0, "_sudo_sh": 0}
_census_sites = []
for _f in _ESCALATION_PATHS:
    with open(_f, encoding="utf-8") as _esc_fh:
        _tree = _ast.parse(_esc_fh.read())
    for _n in _ast.walk(_tree):
        if not isinstance(_n, _ast.Call):
            continue
        if getattr(_n.func, "attr", getattr(_n.func, "id", "")) == "_sudo_sh":
            _census["_sudo_sh"] += 1
        for _k in _n.keywords:
            if (_k.arg == "sudo" and isinstance(_k.value, _ast.Constant)
                    and _k.value.value is True and not _is_dispatch(_n)):
                _census["sudo=True"] += 1
                _census_sites.append("%s:%d" % (os.path.relpath(_f, _root), _n.lineno))
check("escalation census: it reads every panel module and root script",
      len(_ESCALATION_PATHS) >= 100 and any(_p.endswith(os.path.join("services", "host_reboot.py"))
                                           for _p in _ESCALATION_PATHS),
      "%d files" % len(_ESCALATION_PATHS))

# The exclusion above could go over-broad and quietly shrink the number the ratchet guards — a
# _is_dispatch() that returned True for everything would report zero remaining work and still pass.
# So count what it excludes and pin that: there are exactly four transports (run_privileged and
# write_root_file in ssh_manager, twice each for the helper-present and no-helper paths, plus
# _run_verb in system_ops), plus two for write_content_cron, whose destination is per-user and so
# cannot live in WRITE_TARGETS, and one for write_root_crontab (ssh_manager/cron.py), whose content is
# checked line by line (privileged.root_crontab_problem) and installed by `crontab -u root -`, plus three for a managed
# host's websites (ssh_manager/websites_host.py): a website verb through the helper placed there
# (privileged_websites.remote_verb_command, validated like helper_argv), the read-only host check and the
# placing of that helper, both fixed texts built in privileged_websites. Raise this only when the verb layer genuinely gains another one.
_excluded = 0
for _f in _ESCALATION_PATHS:
    with open(_f, encoding="utf-8") as _esc_fh:
        _tree = _ast.parse(_esc_fh.read())
    for _n in _ast.walk(_tree):
        if not isinstance(_n, _ast.Call):
            continue
        for _k in _n.keywords:
            if (_k.arg == "sudo" and isinstance(_k.value, _ast.Constant)
                    and _k.value.value is True and _is_dispatch(_n)):
                _excluded += 1
check("escalation census: the exclusion covers exactly the 10 known transports",
      _excluded == 10, "excluded %d" % _excluded)

for _kind, _limit in _CEILING.items():
    check("escalation census: %s sites <= %d (currently %d) — ratchet, never raise"
          % (_kind, _limit, _census[_kind]),
          _census[_kind] <= _limit, "found %d%s" % (
              _census[_kind], (": " + ", ".join(_census_sites)) if _kind == "sudo=True" else ""))
    # ...and the ceiling must be TIGHT. A `<=` bound cannot notice itself being raised — mutation
    # -testing this gate showed exactly that: changing 3 to 9 broke nothing, so the "never raise"
    # half was a comment, not a check. Requiring equality makes converting a site a two-line edit
    # (convert, then lower) and makes ADDING one an explicit, reviewed change to this number
    # rather than something that quietly fits under the slack.
    check("escalation census: the %s ceiling is tight — lower it when a site converts" % _kind,
          _limit == _census[_kind],
          "ceiling %d but %d site(s) found — set _CEILING[%r] = %d (%s)"
          % (_limit, _census[_kind], _kind, _census[_kind],
             ", ".join(_census_sites) if _kind == "sudo=True" else ""))

# tailscale-serve is the only verb whose upstream URL is ASSEMBLED on the far side rather than
# handed in. These prove a caller cannot aim Tailscale Serve at anything but loopback on this box —
# which is a guarantee the old `sudo tailscale <args>` form could not make at all.
check("privileged: tailscale-serve builds a loopback upstream, modern grammar",
      _priv.tool_argv("tailscale-serve", ["serve", "modern", "/", "http", "5000"])
      == ["tailscale", "serve", "--bg", "--https=443", "http://127.0.0.1:5000"])
check("privileged: tailscale-serve builds a loopback upstream, legacy grammar",
      _priv.tool_argv("tailscale-serve", ["funnel", "legacy", "/panel", "https+insecure", "8443"])
      == ["tailscale", "funnel", "--bg", "--https", "443", "/panel",
          "https+insecure://127.0.0.1:8443"])

# ── ts_serve_argv validates its OWN arguments, not just the verb table's ───────────────────────
# Everything above goes through tool_argv, which runs the verb table's validators first. But
# tailscale_integration._ts_serve_args() calls ts_serve_argv() DIRECTLY to build the unprivileged
# command — and that path is tried FIRST, with the root verb only as a fallback. So the verb table
# was guarding the branch that was least likely to run.
#
# `mount` comes straight from the JSON body of POST /api/tailscale/serve. In the legacy grammar it
# is a BARE POSITIONAL, so before this was fixed, "--exit-node=evil" went into the tailscale argv
# as an OPTION rather than a path — argv form stops shell injection, not argument injection. CodeQL
# py/command-line-injection #375 traced exactly that, request body to subprocess, and was right; an
# older dismissal of the same alert had called it a false positive on the grounds that there is no
# shell, which is true and does not address this.
#
# These call the function DIRECTLY, the way the unprivileged path does. Going through tool_argv
# here would test the wrong door.
for _m in ("--exit-node=evil", "-T", "--set-path=/x", "../../etc", "//evil.example.com",
           "/a b", "/x\ty", "-"):
    _raised = False
    try:
        _priv.ts_serve_argv("serve", "legacy", _m, "http", "5000")
    except _priv.VerbError:
        _raised = True
    check("privileged: ts_serve_argv itself rejects mount %r (direct call, no verb table)" % _m,
          _raised)
# ── _ts_mount REBUILDS its result from a literal alphabet ─────────────────────────────────────
# Two properties, and the first is the one that matters if the regex is ever edited wrong: the
# returned string can only contain characters from _MOUNT_ALPHABET, whatever the pattern says.
# The second is why CodeQL alert #375 stayed open after the validation was added — a function that
# validates and hands back the caller's own object reads as pass-through to a taint tracker, so the
# flow ran straight through it. Rebuilding means the result carries no data from the request.
for _ok in ("/", "/panel", "/a/b/c", "/x.y_z-1", "/" + "a" * 32):
    eq("privileged: _ts_mount(%r) is unchanged in value" % _ok, _priv._ts_mount(_ok), _ok)
    check("privileged: _ts_mount(%r) returns characters from the literal alphabet only" % _ok,
          all(c in _priv._MOUNT_ALPHABET for c in _priv._ts_mount(_ok)))
_mnt_in = "".join(["/", "p", "a", "n", "e", "l"])          # built at runtime, not interned
check("privileged: _ts_mount's result is a NEW string, not the input object",
      _priv._ts_mount(_mnt_in) is not _mnt_in)
check("privileged: the alphabet itself contains nothing shell- or option-significant",
      not any(c in _priv._MOUNT_ALPHABET for c in " \t\n;|&$`'\"\\()<>*?[]{}~!#%^+=,:@"))

check("privileged: ts_serve_argv still builds the legitimate modern argv",
      _priv.ts_serve_argv("serve", "modern", "/panel", "http", "5000")
      == ["tailscale", "serve", "--bg", "--https=443", "--set-path=/panel",
          "http://127.0.0.1:5000"])
check("privileged: ts_serve_argv still builds the legitimate legacy argv",
      _priv.ts_serve_argv("funnel", "legacy", "/", "https+insecure", "8443")
      == ["tailscale", "funnel", "--bg", "--https", "443", "/",
          "https+insecure://127.0.0.1:8443"])
for _bad_verb, _bad_gram, _bad_scheme, _bad_port in (
        ("logout", "legacy", "http", "5000"), ("serve", "sneaky", "http", "5000"),
        ("serve", "legacy", "ftp", "5000"), ("serve", "legacy", "http", "99999")):
    _raised = False
    try:
        _priv.ts_serve_argv(_bad_verb, _bad_gram, "/", _bad_scheme, _bad_port)
    except _priv.VerbError:
        _raised = True
    check("privileged: ts_serve_argv rejects (%s,%s,%s,%s) on a direct call"
          % (_bad_verb, _bad_gram, _bad_scheme, _bad_port), _raised)
for _bad in (["serve", "modern", "../../etc", "http", "5000"],
             ["serve", "modern", "//evil.example.com", "http", "5000"],
             ["serve", "modern", "/", "ftp", "5000"],
             ["logout", "modern", "/", "http", "5000"],
             ["serve", "modern", "/", "http", "0"],
             ["serve", "sneaky", "/", "http", "5000"]):
    check("privileged: tailscale-serve refuses %r" % (_bad,),
          _ufw_raises_verb(lambda b=_bad: _priv.check_args("tailscale-serve", b)))
# ── The offline DB repair: the path comes from root's config, never from the caller ────────────
# do_panel_db_repair takes ZERO arguments. That is the security property, not a convenience: the
# old form composed `sudo systemd-run ... bash -c "<panel venv python> <panel dir>/db_maintenance.py"`,
# so root ran the panel user's interpreter on the panel user's script out of a checkout that
# `git pull` rewrites. A verb that accepted a path would be the same hole with validation bolted on.
_dbr_conf = _helper.PANEL_CONF
_dbr_dbm = _helper.DBM_PATH
# The launchers too: a refusal that regressed went on to a real `systemd-run --unit=panel-db-repair`
# (a real unit as root on CI) or forked this process into a detached child stopping the panel,
# before the check could go red. Recorded instead, so a launch that should not happen is named.
_dbr_saved = {_n: getattr(_helper, _n) for _n in ("_job_launcher_available", "_launch_job", "_fork_detached")}
_dbr_launched = []
_helper._job_launcher_available = lambda: False
_helper._launch_job = lambda *a, **k: _dbr_launched.append(("job",) + a) or 99
_helper._fork_detached = lambda *a, **k: _dbr_launched.append(("fork",) + a[1:]) or 99
try:
    import tempfile as _tf_dbr
    _dbr_dir = _tf_dbr.mkdtemp()

    # panel.conf parsing: comments, blank lines and stray whitespace are all tolerated.
    _cfgp = os.path.join(_dbr_dir, "panel.conf")
    with open(_cfgp, "w", encoding="utf-8") as _fh:
        _fh.write("# written by install.sh\n\n  db_path = /var/lib/panel/panel.db  \n")
    _helper.PANEL_CONF = _cfgp
    eq("helper: panel.conf parses key=value, ignoring comments and blanks",
       _helper.panel_conf().get("db_path"), "/var/lib/panel/panel.db")

    # A missing conf is an empty dict, not a crash and not a guess.
    _helper.PANEL_CONF = os.path.join(_dbr_dir, "absent.conf")
    eq("helper: a missing panel.conf reads as empty, not a guessed path", _helper.panel_conf(), {})
    check("helper: db-repair refuses to run with no db_path configured",
          _helper.do_panel_db_repair([], None) == 1)

    # A relative path, or one that does not exist, is refused rather than "repaired".
    for _bad in ("relative/panel.db", os.path.join(_dbr_dir, "does-not-exist.db")):
        with open(_cfgp, "w", encoding="utf-8") as _fh:
            _fh.write("db_path=%s\n" % _bad)
        _helper.PANEL_CONF = _cfgp
        # Named by the path's shape, not the temp dir: a name holding a mkdtemp path differs from run
        # to run, which made it read as "ran only as root" in ci.yml's root step (review 1011e).
        check("helper: db-repair refuses db_path %r"
              % (_bad if not os.path.isabs(_bad) else "<tmp>/" + os.path.basename(_bad)),
              _helper.do_panel_db_repair([], None) == 1)

    # With a real database configured but NO root-owned db_maintenance beside the helper, it must
    # still refuse — running the checkout's copy is precisely what this verb exists to avoid.
    _realdb = os.path.join(_dbr_dir, "panel.db")
    open(_realdb, "wb").close()
    with open(_cfgp, "w", encoding="utf-8") as _fh:
        _fh.write("db_path=%s\n" % _realdb)
    _helper.PANEL_CONF = _cfgp
    _helper.DBM_PATH = os.path.join(_dbr_dir, "not-installed.py")
    check("helper: db-repair refuses when db_maintenance is not installed root-owned",
          _helper.do_panel_db_repair([], None) == 1)
    check("helper: ...and none of those refusals launched a job or forked", not _dbr_launched, repr(_dbr_launched))
finally:
    _helper.PANEL_CONF = _dbr_conf
    _helper.DBM_PATH = _dbr_dbm
    for _n, _v in _dbr_saved.items():
        setattr(_helper, _n, _v)

# ── ...and it runs as the database directory's owner, not as root ──────────────────────────────
# It ran as root and nothing handed the result back: repair() CREATES every file it leaves (the
# rebuilt database, or a restored backup, is renamed over panel.db), so a repair made panel.db
# root:root 0600 and the panel, started again straight afterwards, could not open its own
# database. Driven through the real _db_repair_detached on a helper copy whose fork, setsid, _exit,
# dup2 and subprocess.run are recorders, so nothing forks, detaches or runs.
import pwd as _pwd_dbo
_dbo = _sandboxed_helper()
_dbo_dir = _tempfile.mkdtemp(prefix="panel-dbrepair-")
# A helper without these fails the checks below by name instead of crashing the part.
for _dbo_fn, _dbo_dflt in (("_db_repair_account", lambda p: None), ("_db_repair_as", lambda a: None),
                           ("_db_repair_reclaim", lambda p, a: None)):
    if not hasattr(_dbo, _dbo_fn):
        setattr(_dbo, _dbo_fn, _dbo_dflt)
try:
    _dbo_data = os.path.join(_dbo_dir, "data")
    os.makedirs(_dbo_data)
    _dbo_db = os.path.join(_dbo_data, "panel.db")
    open(_dbo_db, "wb").close()
    _dbo_me = _pwd_dbo.getpwuid(os.getuid())
    eq("db-repair: the repair account is the owner of the database's directory",
       getattr(_dbo._db_repair_account(_dbo_db), "pw_uid", None), _dbo_me.pw_uid)
    # A data/ the panel user swapped for a link to a root-owned directory must not hand the repair
    # back to root. It ran as the LINK's owner; since review 1016e data/ is walked as restore and
    # self-update walk theirs, so a link root did not make decides no account at all (no repair).
    # As root the link is root's own, an operator's, and the directory it names decides.
    _dbo_link = os.path.join(_dbo_dir, "linked")
    os.symlink("/", _dbo_link)
    eq("db-repair: a data dir replaced by the panel user's link to a root-owned dir is not repaired "
       "as root",
       getattr(_dbo._db_repair_account(os.path.join(_dbo_link, "panel.db")), "pw_uid", None),
       0 if os.geteuid() == 0 else None)
    check("db-repair: no directory to ask means no account (the repair does not run)",
          _dbo._db_repair_account(os.path.join(_dbo_dir, "absent", "panel.db")) is None)
    check("db-repair: a root-owned data directory runs as root, with nothing to drop",
          _dbo._db_repair_as(_pwd_dbo.getpwuid(0)) == {})

    class _DboExit(BaseException):
        pass

    class _DboProxy:
        def __init__(self, real, **over):
            self._real = real
            self.__dict__.update(over)

        def __getattr__(self, n):
            return getattr(self._real, n)

    def _dbo_exit(code):
        raise _DboExit(code)

    _dbo_calls = []
    _dbo_drops = []
    _dbo.os = _DboProxy(os, setsid=lambda: None, fork=lambda: 0, _exit=_dbo_exit,
                        dup2=lambda a, b: None)
    _dbo.subprocess = _DboProxy(_sp, run=lambda argv, **kw: (_dbo_calls.append((list(argv), kw))
                                                             or _sp.CompletedProcess(argv, 0)))
    _dbo.resolve = lambda n: "/usr/bin/" + n
    _dbo.SYSTEM_PYTHON = (sys.executable,)
    _dbo._drop_to = lambda pw, own_groups=False: _dbo_drops.append(pw.pw_uid) or True

    def _dbo_drive():
        del _dbo_calls[:]
        del _dbo_drops[:]
        try:
            _dbo._db_repair_detached(_dbo_db)
        except _DboExit:
            pass  # the stubbed exit ends the repair here
        return [c for c in _dbo_calls if "repair" in c[0]]

    _dbo_rep = _dbo_drive()
    check("db-repair: stop, repair, start — the positive control",
          [c[0][-2:] for c in _dbo_calls] == [["stop", _dbo.PANEL_UNIT], ["repair", _dbo_db],
                                              ["start", _dbo.PANEL_UNIT]],
          repr([c[0] for c in _dbo_calls]))
    _dbo_pre = _dbo_rep[0][1].get("preexec_fn") if len(_dbo_rep) == 1 else None
    if _dbo_pre is not None:
        _dbo_pre()     # the stubbed _drop_to records; nothing here changes this process's uid
    check("db-repair: the repair itself drops to the directory's owner before it runs",
          _dbo_drops == [_dbo_me.pw_uid], "drops=%r calls=%r" % (_dbo_drops, _dbo_rep))
    check("db-repair: with that account's HOME, not root's",
          len(_dbo_rep) == 1 and _dbo_rep[0][1].get("env", {}).get("HOME") == _dbo_me.pw_dir)
    check("db-repair: systemctl stop/start stay root (no drop on them)",
          all("preexec_fn" not in c[1] for c in _dbo_calls if "systemctl" in c[0][0]))
    # Dropping before exec means db_maintenance never starts as root, so ITS reclaim of files an
    # earlier root-run repair left root:root 0600 never ran, and the repair could not open the
    # database it was asked to fix. The helper reclaims, as root, after the stop and before the
    # repair: the recorder notes how many subprocess calls came before it.
    _dbo_rec = []
    _dbo_real_reclaim = _dbo._db_repair_reclaim
    _dbo._db_repair_reclaim = lambda p, a: _dbo_rec.append((p, a.pw_uid, len(_dbo_calls)))
    try:
        _dbo_drive()
    finally:
        _dbo._db_repair_reclaim = _dbo_real_reclaim
    check("db-repair: the files are handed back to the owner after the stop, before the repair",
          _dbo_rec == [(_dbo_db, _dbo_me.pw_uid, 1)] and len(_dbo_calls) == 3,
          "reclaims=%r calls=%r" % (_dbo_rec, [c[0] for c in _dbo_calls]))
    # What the reclaim hands over. This suite is not root, so fstat reports the regular files as
    # root's and fchown records: a regular, single-link panel.db and .backup go to the owner; a
    # symlinked -shm and a hard-linked -wal must not (root would be giving away another file); and
    # nothing moves when the directory is not the account's (a link swapped in after the lookup).
    _dbo_rd = os.path.join(_dbo_dir, "reclaim")
    os.makedirs(_dbo_rd)
    for _n in ("panel.db", "panel.db.backup", "elsewhere", "other-file"):
        open(os.path.join(_dbo_rd, _n), "wb").close()
    os.link(os.path.join(_dbo_rd, "elsewhere"), os.path.join(_dbo_rd, "panel.db-wal"))
    os.symlink(os.path.join(_dbo_rd, "other-file"), os.path.join(_dbo_rd, "panel.db-shm"))
    _dbo_ino = {_n: os.lstat(os.path.join(_dbo_rd, _n)).st_ino
                for _n in ("panel.db", "panel.db.backup", "elsewhere", "other-file")}
    _dbo_chowned = []

    def _dbo_fstat(fd):
        _st = os.fstat(fd)
        if not _stat.S_ISREG(_st.st_mode):
            return _st
        _f = list(_st[:10])
        _f[4] = 0          # st_uid: root's, as an earlier root-run repair left it
        return os.stat_result(_f)

    _dbo_os_before = _dbo.os
    _dbo.os = _DboProxy(os, fstat=_dbo_fstat,
                        fchown=lambda fd, uid, gid: _dbo_chowned.append((os.fstat(fd).st_ino,
                                                                         uid, gid)))
    try:
        _dbo._db_repair_reclaim(os.path.join(_dbo_rd, "panel.db"), _dbo_me)
        _dbo_mine = sorted(_dbo_chowned)
        del _dbo_chowned[:]
        _dbo._db_repair_reclaim(os.path.join(_dbo_rd, "panel.db"), _pwd_dbo.struct_passwd(
            (_dbo_me.pw_name, "x", _dbo_me.pw_uid + 4242, _dbo_me.pw_gid, "", _dbo_me.pw_dir,
             "/bin/sh")))
        _dbo_notmine = list(_dbo_chowned)
    finally:
        _dbo.os = _dbo_os_before
    check("db-repair: a root-owned panel.db and .backup are handed back to the directory's owner",
          _dbo_mine == sorted([(_dbo_ino["panel.db"], _dbo_me.pw_uid, _dbo_me.pw_gid),
                               (_dbo_ino["panel.db.backup"], _dbo_me.pw_uid, _dbo_me.pw_gid)]),
          "chowned=%r inodes=%r" % (_dbo_mine, _dbo_ino))
    check("db-repair: a symlinked or hard-linked member is not handed over",
          not {_i for _i, _u, _g in _dbo_mine} & {_dbo_ino["elsewhere"], _dbo_ino["other-file"]})
    check("db-repair: nothing is handed over when the directory is not that account's",
          _dbo_notmine == [], repr(_dbo_notmine))
    # A drop that does not take must stop the repair, not let it carry on as root.
    _dbo._drop_to = lambda pw, own_groups=False: False
    _dbo_raised, _dbo_other = False, None
    try:
        _dbo_pre()
    except OSError:
        _dbo_raised = True
    except Exception as _e:
        _dbo_other = _e
    check("db-repair: a drop that does not take raises in the child instead of running as root",
          _dbo_raised, "raised %r, not OSError" % (_dbo_other,))
    # And with no account at all, nothing is stopped and nothing is repaired.
    _dbo._db_repair_account = lambda p: None
    _dbo_drive()
    check("db-repair: no account means no stop and no repair",
          not [c for c in _dbo_calls if "stop" in c[0] or "repair" in c[0]],
          repr([c[0] for c in _dbo_calls]))
finally:
    _shutil.rmtree(_dbo_dir, ignore_errors=True)

def _assign_names(node):
    """The plain names an assignment binds, `A = ...` and `A, B = ...` alike."""
    names = []
    for _t2 in node.targets:
        _elts = _t2.elts if isinstance(_t2, (_ast_scan.Tuple, _ast_scan.List)) else [_t2]
        names.extend(_e.id for _e in _elts if isinstance(_e, _ast_scan.Name))
    return names


# Which statements bind a name at top level, and how to read it off each.
_NAME_READERS = (
    ((_ast_scan.FunctionDef, _ast_scan.AsyncFunctionDef, _ast_scan.ClassDef), lambda n: [n.name]),
    (_ast_scan.Assign, _assign_names),
    (_ast_scan.ImportFrom, lambda n: [_a.asname or _a.name for _a in n.names]),
    (_ast_scan.Import, lambda n: [(_a.asname or _a.name).split(".")[0] for _a in n.names]),
)


def _stmt_names(node):
    """The names one simple top-level statement binds: a def or class, an assignment, an import.

    Anything else binds nothing here; a try or an if is walked by _body_names instead.
    """
    for _types, _read in _NAME_READERS:
        if isinstance(node, _types):
            return _read(node)
    return []


# A module attribute bound inside a top-level try or if is as real as one bound outside it:
# app.py's PANEL_COMMIT is set in a try/except, and a stub of it read as a stub of nothing.
# A top-level `with` too (review 1012c): a fuzz harness imports its target inside
# `with atheris.instrument_imports():`, and its name read as never bound.
_BLOCK_STMTS = (_ast_scan.Try, _ast_scan.If, _ast_scan.With) + (
    (_ast_scan.TryStar,) if hasattr(_ast_scan, "TryStar") else ())


def _body_names(body, out):
    """Add to `out` every name the statements in `body` bind, descending into try and if blocks."""
    for _n in body:
        if isinstance(_n, _BLOCK_STMTS):
            for _blk in [_n.body, getattr(_n, "orelse", []), getattr(_n, "finalbody", [])] + [
                    _h.body for _h in getattr(_n, "handlers", [])]:
                _body_names(_blk, out)
        else:
            out.update(_stmt_names(_n))


def _module_toplevel_names(path):
    """Every name a module defines or imports at top level, by AST — no importing.

    Importing a panel module to ask `dir()` would boot eventlet, threads and a Flask app; this only
    needs to know what names EXIST, which the syntax tells us.
    """
    out = set()
    try:
        _t = _ast_scan.parse(open(path, encoding="utf-8").read())
    except (SyntaxError, OSError):
        return out
    _body_names(_t.body, out)
    return out


# ── A stub must land on the module that RESOLVES the name ─────────────────────────────────────
# `mod.name = fake` on a module that has no `name` creates a NEW attribute and returns quietly. If
# the real function lives elsewhere, the stub never takes effect and the harness measures — or
# tests — un-stubbed code while looking like it worked.
#
# This is not hypothetical. Splitting monitoring out of app.py left four stubs in tools/perf_bench.py
# pointing at app's re-exports while _monitor_pass resolved the names in its own namespace; combined
# with a lost setup_complete flag, the benchmark spent every run timing a 199-byte redirect to
# /setup and printing a table that looked entirely plausible.
#
# READS of a missing attribute already fail loudly with AttributeError. Assignments do not, so
# those are what this checks.
# Every module of this repository a test can alias, not just the three at the root (review 1011d):
# `from panel.ops import system_ops as _so` and `import panel.x as y` were never recorded, and
# tests/unit/ — where most stubs live — was never read, so ~1,600 assignments went unexamined.
# A package's attributes are its own top-level names plus its submodules. The privileged helper has
# no .py name, so it is named here by its path (part05's `_helper`, part12's `_pbh`, part31's `mod`).
_R16D_HELPER_MOD = "tools/panel-helper"


def _r14d_modfile(dotted):
    """The file of repository module `dotted` (a package's __init__.py), or None.

    A script loaded by its path has no dotted name; it is keyed `path:<repo-relative file>`.
    """
    if dotted == _R16D_HELPER_MOD:
        return _helper_path
    if dotted.startswith(_R18D_PATH_KEY):
        _pf = os.path.join(_root, *dotted[len(_R18D_PATH_KEY):].split("/"))
        return _pf if os.path.isfile(_pf) else None
    _p = os.path.join(_root, *dotted.split("."))
    if os.path.isfile(os.path.join(_p, "__init__.py")):
        return os.path.join(_p, "__init__.py")
    if os.path.isfile(_p + ".py"):
        return _p + ".py"
    # app, manage and db_maintenance live in panel/install/, which the runner puts on sys.path after
    # the root: `import app` binds that file, so every stub through it is read too.
    _pi = os.path.join(_root, "panel", "install", dotted + ".py")
    return _pi if "." not in dotted and os.path.isfile(_pi) else None


_stub_names_cache = {}


def _r14d_stub_names(dotted):
    if dotted not in _stub_names_cache:
        _mf = _r14d_modfile(dotted)
        _names = _module_toplevel_names(_mf)
        if _mf.endswith("__init__.py"):
            _pkg = os.path.dirname(_mf)
            _names |= {_e[:-3] if _e.endswith(".py") else _e for _e in os.listdir(_pkg)
                       if _e.endswith(".py") or os.path.isfile(os.path.join(_pkg, _e, "__init__.py"))}
        _stub_names_cache[dotted] = _names
    return _stub_names_cache[dotted]


def _r14d_import_aliases(node, carried):
    """{name: dotted module} one Import / ImportFrom statement binds to a repository module."""
    if isinstance(node, _ast_scan.Import):
        return _r14d_plain_import_aliases(node)
    if isinstance(node, _ast_scan.ImportFrom) and node.module and not node.level:
        return _r14d_from_import_aliases(node, carried)
    return {}


def _r14d_plain_import_aliases(node):
    """`import panel.x as y` / `import app`: `import panel.x` binds `panel`, so only `as` names it."""
    out = {}
    for _a in node.names:
        if (_a.asname or "." not in _a.name) and _r14d_modfile(_a.name):
            out[_a.asname or _a.name] = _a.name
    return out


def _r14d_from_import_aliases(node, carried):
    """`from panel.ops import system_ops as so` and `from unit.part12 import _p9_core`."""
    out = {}
    for _a in node.names:
        _target = _r14d_from_target(node.module, _a.name, carried)
        if _target:
            out[_a.asname or _a.name] = _target
    return out


def _r14d_from_target(module, name, carried):
    """The repository module `from module import name` binds, or None."""
    if module in carried:
        return carried[module].get(name)
    return module + "." + name if _r14d_modfile(module + "." + name) else None


def _r14d_sys_modules_alias(node):
    """{name: dotted module} for `name = sys.modules["mod"]` on a repository module, else {}."""
    if not (isinstance(node, _ast_scan.Assign) and isinstance(node.value, _ast_scan.Subscript)):
        return {}
    _key = node.value.slice
    if not (getattr(getattr(node.value, "value", None), "attr", "") == "modules"
            and isinstance(_key, _ast_scan.Constant) and isinstance(_key.value, str)
            and _r14d_modfile(_key.value)):
        return {}
    return {_t.id: _key.value for _t in node.targets if isinstance(_t, _ast_scan.Name)}


def _r16d_import_module_alias(node):
    """{name: dotted module} for `name = <…>.import_module("mod")` on a repository module, else {}.

    `_mon6 = _il6.import_module("panel.services.monitoring")` and part10's
    `__import__("importlib").import_module(…)`: ten such bindings under tests/ were read as no
    alias at all (review 1012a), so every stub through them went unchecked.
    """
    _v = getattr(node, "value", None)
    if not (isinstance(node, _ast_scan.Assign) and isinstance(_v, _ast_scan.Call)
            and getattr(_v.func, "attr", getattr(_v.func, "id", "")) == "import_module"
            and _v.args and isinstance(_v.args[0], _ast_scan.Constant)
            and isinstance(_v.args[0].value, str) and _r14d_modfile(_v.args[0].value)):
        return {}
    return {_t.id: _v.args[0].value for _t in node.targets if isinstance(_t, _ast_scan.Name)}


def _r16d_names_helper(node):
    """Does `node` (a spec-building call's argument) name the privileged helper's file?"""
    return any((isinstance(_x, _ast_scan.Name) and _x.id == "_helper_path")
               or (isinstance(_x, _ast_scan.Constant) and isinstance(_x.value, str)
                   and _x.value.endswith("panel-helper"))
               for _x in _ast_scan.walk(node))


def _r16d_helper_aliases(tree):
    """{name: the helper} for each `name = module_from_spec(spec)` whose spec loads tools/panel-helper."""
    _assigns = _r16d_call_assigns(tree)
    _specs = {_t for _v, _ts in _assigns if _r16d_loads_helper(_v) for _t in _ts}
    return {_t: _R16D_HELPER_MOD for _v, _ts in _assigns if _r16d_spec_module(_v, _specs) for _t in _ts}


def _r16d_call_assigns(tree):
    """[(call, [names])] for each `names = call(...)` in `tree`."""
    return [(_n.value, [_t.id for _t in _n.targets if isinstance(_t, _ast_scan.Name)])
            for _n in _ast_scan.walk(tree)
            if isinstance(_n, _ast_scan.Assign) and isinstance(_n.value, _ast_scan.Call)]


def _r16d_spec_module(call, specs):
    """Is `call` module_from_spec(<one of specs>)?"""
    return (getattr(call.func, "attr", getattr(call.func, "id", "")) == "module_from_spec"
            and bool(call.args) and getattr(call.args[0], "id", None) in specs)


def _r16d_loads_helper(call):
    """Is `call` a spec_from_*(…) naming tools/panel-helper's file?"""
    return (getattr(call.func, "attr", "").startswith("spec_from_")
            and any(_r16d_names_helper(_a) for _a in call.args))


# ── A repository script loaded by its path (review 1012c) ──────────────────────────────────────
# Only tools/panel-helper was read this way, so a stub through a module loaded from
# .github/scripts/x.py or tools/x.py (part26's CSA.read_rows, part06's _cd.ACCEPTED_FILE, part28's
# _cg28 through its _load28 factory) set a new attribute after a rename while the real one ran.
# The path is worked out from the source: literals, os.path.join, +, a name bound to one, a
# dirname chain of __file__, the suites' root names, and a loader's parameter at its call site.
_R18D_PATH_KEY = "path:"
_R18D_ROOT_NAME = re.compile(r"_root|_repo_root|REPO_ROOT|ROOT|_UNIT_ROOT|_ROOT\w*|_R\d+")
# A load whose path the reader could not work out: kept, so it can be named rather than dropped.
_R19D_UNREAD = "<unread>"
# A path built from a function's own parameter: worked out at each call site, never in the function.
_R20D_PARAM = "<param>"


def _r18d_eval_path(e, env, here):
    """The repo-relative path expression `e` builds ("" for the root itself), or None.

    `env` is {name: value} for the names bound so far; `here` is the file's own repo-relative path.
    """
    if isinstance(e, _ast_scan.Constant) and isinstance(e.value, str):
        return e.value
    if isinstance(e, _ast_scan.Name):
        return _r18d_eval_name(e.id, env, here)
    if isinstance(e, _ast_scan.BinOp) and isinstance(e.op, _ast_scan.Add):
        _l, _r = _r18d_eval_path(e.left, env, here), _r18d_eval_path(e.right, env, here)
        return None if None in (_l, _r) else _l + _r
    if isinstance(e, _ast_scan.Starred):
        return _r18d_eval_starred(e, env, here)
    return _r18d_eval_call(e, env, here) if isinstance(e, _ast_scan.Call) else None


def _r18d_eval_name(name, env, here):
    """A name's path: one bound earlier, the file's own (__file__), "" for a root name, else None."""
    if name in env:
        return env[name]
    if name == "__file__":
        return here
    return "" if _R18D_ROOT_NAME.fullmatch(name) else None


def _r18d_eval_starred(e, env, here):
    """`*rel.split("/")` inside a join: the path `rel` holds."""
    if isinstance(e.value, _ast_scan.Call) and getattr(e.value.func, "attr", None) == "split":
        return _r18d_eval_path(e.value.func.value, env, here)     # join(root, *rel.split("/"))
    return None


def _r18d_path_join(parts):
    return "/".join(_p.strip("/") for _p in parts if _p) if parts else None


def _r18d_path_dirname(parts):
    if len(parts) != 1:
        return None
    if _R20D_PARAM in parts[0]:
        return parts[0]                  # still built from a parameter, whatever is cut off it
    return parts[0].rsplit("/", 1)[0] if "/" in parts[0] else ""


def _r18d_path_same(parts):
    return parts[0] if len(parts) == 1 else None


# The calls a path is built with, by name, each given its arguments' paths.
_R18D_PATH_CALLS = dict({"join": _r18d_path_join, "dirname": _r18d_path_dirname},
                        **dict.fromkeys(("abspath", "realpath", "normpath", "str", "fspath", "Path"),
                                        _r18d_path_same))


def _r18d_eval_call(e, env, here):
    """The path a call (os.path.join, dirname, abspath, str, Path, ...) builds, or None."""
    _parts = [_r18d_eval_path(_a, env, here) for _a in e.args]
    if None in _parts or e.keywords:
        return None
    _how = _R18D_PATH_CALLS.get(getattr(e.func, "attr", getattr(e.func, "id", None)))
    return _how(_parts) if _how else None


def _r18d_scope_assigns(scope):
    """The `x = …` statements of one scope (module or function), in source order, not nested ones."""
    out, todo = [], list(_ast_scan.iter_child_nodes(scope))
    while todo:
        _n = todo.pop()
        if isinstance(_n, (_ast_scan.FunctionDef, _ast_scan.AsyncFunctionDef, _ast_scan.ClassDef,
                           _ast_scan.Lambda)):
            continue
        if isinstance(_n, _ast_scan.Assign):
            out.append(_n)
        todo.extend(_ast_scan.iter_child_nodes(_n))
    return sorted(out, key=lambda _n: (_n.lineno, _n.col_offset))


def _r18d_spec_path(call, env, here):
    """The path a spec_from_file_location / spec_from_loader(SourceFileLoader) call names, or None."""
    _fn = getattr(call.func, "attr", getattr(call.func, "id", ""))
    if _fn == "spec_from_file_location" and len(call.args) >= 2:
        return _r18d_eval_path(call.args[1], env, here)
    _ld = call.args[1] if _fn == "spec_from_loader" and len(call.args) >= 2 else None
    if (isinstance(_ld, _ast_scan.Call) and getattr(_ld.func, "attr", getattr(_ld.func, "id", ""))
            == "SourceFileLoader" and len(_ld.args) >= 2):
        return _r18d_eval_path(_ld.args[1], env, here)
    return None


def _r18d_scope_loads(assigns, env, here, factories):
    """{name: repo-relative file} for each module one scope loads by path.

    A load is `name = module_from_spec(spec)`, or `name = loader(…)` of a factory in `factories`.
    `env` gains every other name's path value.
    """
    specs, loads = {}, {}
    for _a in assigns:
        _names, _got = _r18d_assign_load(_a, specs, env, here, factories)
        if _got is not None:
            loads.update(dict.fromkeys(_names, _got))
    return loads


def _r18d_assign_load(assign, specs, env, here, factories):
    """(the names `assign` binds, the file it loads or None); a spec or a path value is recorded."""
    _names = [_t.id for _t in assign.targets if isinstance(_t, _ast_scan.Name)]
    _v = assign.value
    _fn = getattr(_v.func, "attr", getattr(_v.func, "id", None)) if isinstance(_v, _ast_scan.Call) else None
    if _fn in ("spec_from_file_location", "spec_from_loader"):
        specs.update(dict.fromkeys(_names, _r18d_spec_path(_v, env, here)))
        return _names, None
    if _fn == "module_from_spec" and _v.args and getattr(_v.args[0], "id", None) in specs:
        return _names, _r19d_or_unread(specs[_v.args[0].id])
    if _fn in factories and isinstance(_v.func, _ast_scan.Name):
        return _names, _r18d_factory_load(factories[_fn], _v, env, here, factories)
    env.update(dict.fromkeys(_names, _r18d_eval_path(_v, env, here)))
    return _names, None


def _r19d_or_unread(rel):
    return _R19D_UNREAD if rel is None else rel


def _r18d_factory_load(fn, call, env, here, factories):
    """The file a loader function `fn` returns when called as `call`, its parameters bound."""
    _params = [_a.arg for _a in fn.args.args]
    _env = dict(env)
    _env.update({_p: _r18d_eval_path(_x, env, here) for _p, _x in zip(_params, call.args)})
    _env.update({_k.arg: _r18d_eval_path(_k.value, env, here) for _k in call.keywords if _k.arg})
    _loads = _r18d_scope_loads(_r18d_scope_assigns(fn), _env, here, {})
    _ret = [_r.value.id for _r in _ast_scan.walk(fn)
            if isinstance(_r, _ast_scan.Return) and isinstance(_r.value, _ast_scan.Name)]
    return next((_loads[_n] for _n in _ret if _n in _loads), None)


def _r18d_path_aliases(tree, here):
    """{name: `path:<file>` (or the helper)} for each module loaded from a repository file by path."""
    loads = {}
    for _scope, _loads in _r19d_scoped_loads(tree, here):
        loads.update(_loads)
    out = {_name: _r18d_path_alias_of((_rel or "").strip("/")) for _name, _rel in loads.items()}
    return {_k: _v for _k, _v in out.items() if _v}


def _r19d_scoped_loads(tree, here):
    """[(scope, {name: repo-relative file, or _R19D_UNREAD})] for the module, then each function.

    A root imported under another name is a root (review 1012d: part75's
    `from unit.part05 import _root as _root75` made its i18n_scan load no alias, silently).
    """
    funcs = [_f for _f in _ast_scan.walk(tree) if isinstance(_f, (_ast_scan.FunctionDef, _ast_scan.AsyncFunctionDef))]
    factories = {_f.name: _f for _f in funcs if _r18d_loads_a_spec(_f)}
    env = dict.fromkeys(_r19d_root_imports(tree), "")
    out = [(tree, _r18d_scope_loads(_r18d_scope_assigns(tree), env, here, factories))]
    return out + [(_f, _r18d_scope_loads(_r18d_scope_assigns(_f), dict(env, **_r20d_param_env(_f)), here,
                                         factories)) for _f in funcs]


def _r20d_param_env(fn):
    """{parameter: _R20D_PARAM} for every parameter of function `fn`."""
    _a = fn.args
    _all = _a.posonlyargs + _a.args + _a.kwonlyargs + [_x for _x in (_a.vararg, _a.kwarg) if _x]
    return {_x.arg: _R20D_PARAM for _x in _all}


def _r19d_root_imports(tree):
    """The names an import binds to a root by any name (`from unit.part05 import _root as R`)."""
    return {_a.asname or _a.name for _n in _ast_scan.walk(tree) if isinstance(_n, _ast_scan.ImportFrom)
            for _a in _n.names if _R18D_ROOT_NAME.fullmatch(_a.name)}


def _r19d_unread_loads(tree, here):
    """Names a module is loaded into by a path the reader could not work out, in every scope.

    A load whose path is built from its function's own parameter is a loader's, read at each call
    site instead, where an unread one is named. Every function with a parameter was skipped whole
    (review 1013a), so an unreadable load in a test helper taking `case`, or a loader's call site
    inside one, was dropped without a word.
    """
    return sorted([_name for _scope, _loads in _r19d_scoped_loads(tree, here)
                   for _name, _rel in _loads.items() if _rel == _R19D_UNREAD] + _r21d_unread_calls(tree, here))


def _r21d_unread_calls(tree, here):
    """`loader@line` for each loader call that is not `name = loader(…)` and loads by an unread path.

    Only a call assigned to a plain name was read (review 1015a): `_ld(where())` as a statement,
    `self.m = _ld(…)`, `return _ld(…)`, and a loader that stubs inside and returns nothing, were
    never named. Every module the loader loads counts, not only the one it returns.
    """
    funcs = [_f for _f in _ast_scan.walk(tree) if isinstance(_f, (_ast_scan.FunctionDef, _ast_scan.AsyncFunctionDef))]
    factories = {_f.name: _f for _f in funcs if _r18d_loads_a_spec(_f)}
    env0 = dict.fromkeys(_r19d_root_imports(tree), "")
    out = []
    for _scope, _env in [(tree, dict(env0))] + [(_f, dict(env0, **_r20d_param_env(_f))) for _f in funcs]:
        out += _r21d_scope_unread_calls(_scope, _env, here, factories)
    return out


def _r21d_scope_unread_calls(scope, env, here, factories):
    """`loader@line` for one scope's loader calls that are not `name = loader(…)` and load unread."""
    _assigns = _r18d_scope_assigns(scope)
    _r18d_scope_loads(_assigns, env, here, factories)        # fills env with the scope's paths
    # `name = loader(…)` is left to _r18d_factory_load only where that resolves the module the loader
    # returns (review 1015c): `ok = _st(other())`, whose loader returns something else, was named
    # by neither reader.
    _read = {id(_a.value) for _a in _assigns if any(isinstance(_t, _ast_scan.Name) for _t in _a.targets)
             and not (isinstance(_a.value, _ast_scan.Call) and getattr(_a.value.func, "id", None) in factories
                      and _r18d_factory_load(factories[_a.value.func.id], _a.value, env, here, factories) is None)}
    return ["%s@%d" % (_c.func.id, _c.lineno) for _c in _r21d_scope_calls(scope)
            if id(_c) not in _read and _r21d_call_unread(factories.get(getattr(_c.func, "id", None)), _c, env, here)]


def _r21d_call_unread(fn, call, env, here):
    """Does loader `fn` (None: not a loader), called as `call`, load any module by an unread path?"""
    if fn is None:
        return False
    _p_env = dict(env)
    _p_env.update({_p.arg: _r18d_eval_path(_x, env, here) for _p, _x in zip(fn.args.args, call.args)})
    _p_env.update({_k.arg: _r18d_eval_path(_k.value, env, here) for _k in call.keywords if _k.arg})
    return _R19D_UNREAD in _r18d_scope_loads(_r18d_scope_assigns(fn), _p_env, here, {}).values()


def _r21d_scope_calls(scope):
    """The calls of one scope (module or function), not those inside a nested def, class or lambda."""
    out, todo = [], list(_ast_scan.iter_child_nodes(scope))
    while todo:
        _n = todo.pop()
        if isinstance(_n, (_ast_scan.FunctionDef, _ast_scan.AsyncFunctionDef, _ast_scan.ClassDef,
                           _ast_scan.Lambda)):
            continue
        if isinstance(_n, _ast_scan.Call):
            out.append(_n)
        todo.extend(_ast_scan.iter_child_nodes(_n))
    return out


def _r18d_loads_a_spec(fn):
    """Does the function call module_from_spec (a loader factory)?"""
    return any(getattr(_c.func, "attr", getattr(_c.func, "id", "")) == "module_from_spec"
               for _c in _ast_scan.walk(fn) if isinstance(_c, _ast_scan.Call))


def _r18d_path_alias_of(rel):
    """The alias key for a module loaded from repo file `rel`: the helper, a `path:` key, or None."""
    if rel == "tools/panel-helper":
        return _R16D_HELPER_MOD
    if rel.endswith(".py") and os.path.isfile(os.path.join(_root, *rel.split("/"))):
        return _R18D_PATH_KEY + rel
    return None


def _r14d_aliases(tree, carried, path=None):
    """{name: dotted module} for each module-level name `tree` binds to a repository module.

    `carried` is {"unit.part12": {name: module}, ...}: a part that imports an earlier part's alias
    (`from unit.part12 import _p9_core`) stubs through it. A name copied from an alias
    (`_H = _sm_hosts`) is one too, followed to a fixed point. `path` is the file `tree` was read
    from, for a module it loads by a path built from its own __file__.
    """
    return _r14d_plan_aliases(_r14d_alias_plan(tree, path), carried)


def _r14d_alias_plan(tree, path=None):
    """What _r14d_aliases reads of `tree`, taken in one walk: small lists, not the tree.

    Only an import's answer depends on `carried`, so the gate's fixed point below reads each file's
    plan once per round instead of walking its tree again (about 36 walks of every test file).
    (base aliases, [an import statement, or the {name: module} an assignment binds] in walk order,
    [(source, copy)], [(assigned names, the called function's bare name or None)],
    [(function name, a name one of its returns hands back)]).
    """
    base = _r18d_path_aliases(tree, os.path.relpath(path, _root).replace(os.sep, "/") if path else None)
    base.update(_r16d_helper_aliases(tree))
    steps, copies, calls, returns = [], [], [], []
    for _n in _ast_scan.walk(tree):
        if isinstance(_n, (_ast_scan.Import, _ast_scan.ImportFrom)):
            steps.append(_n)
        elif isinstance(_n, _ast_scan.Assign):
            _r14d_plan_assign(_n, steps, copies, calls)
        elif isinstance(_n, (_ast_scan.FunctionDef, _ast_scan.AsyncFunctionDef)):
            returns += [(_n.name, _r.value.id) for _r in _ast_scan.walk(_n)
                        if isinstance(_r, _ast_scan.Return) and isinstance(_r.value, _ast_scan.Name)]
    return base, steps, copies, calls, returns


def _r14d_plan_assign(node, steps, copies, calls):
    """Add one `x = …` statement to a plan: what it binds, a copy of a name, a call it is bound from."""
    _bound = _r14d_sys_modules_alias(node)
    _bound.update(_r16d_import_module_alias(node))
    steps += [_bound] if _bound else []
    _names = [_t.id for _t in node.targets if isinstance(_t, _ast_scan.Name)]
    if isinstance(node.value, _ast_scan.Name):
        copies += [(node.value.id, _t) for _t in _names]
    elif isinstance(node.value, _ast_scan.Call):
        calls.append((_names, node.value.func.id if isinstance(node.value.func, _ast_scan.Name) else None))


def _r14d_plan_aliases(plan, carried):
    """The answer of _r14d_aliases, from a file's plan (_r14d_alias_plan) and the aliases `carried` from parts."""
    base, steps, copies, calls, returns = plan
    alias = dict(base)
    for _s in steps:
        alias.update(_s if isinstance(_s, dict) else _r14d_import_aliases(_s, carried))
    return _r17d_follow_factories(returns, calls, copies, _r16d_follow_copies(copies, alias))


def _r17d_follow_factories(returns, calls, copies, alias):
    """`alias` plus each name bound from a function that returns one (`_dbo = _sandboxed_helper()`).

    A helper loaded inside a factory and handed back was no alias: part06's eleven stores through
    `_dbo` (SYSTEM_PYTHON, _drop_to, ...) went unread, so a helper rename left them creating new
    attributes while the real ones ran (review 1012b). `returns`, `calls` and `copies` are the plan's.
    """
    for _ in range(4):  # at most 4 rounds, stopping at the first that adds nothing
        _makes = {_f: alias[_r] for _f, _r in returns if _r in alias}
        _added = {_t: _makes[_fn] for _ts, _fn in calls if _fn in _makes for _t in _ts if _t not in alias}
        if not _added:
            break
        alias.update(_added)
        alias = _r16d_follow_copies(copies, alias)
    return alias


def _r16d_follow_copies(copies, alias):
    """`alias` plus each name copied from one (`_H = _sm_hosts`), a copy of a copy included.

    `copies` is the plan's [(source name, copy name)], one per `copy = source` in the tree.
    """
    for _ in range(4):  # at most 4 rounds, stopping at the first that adds nothing
        _added = {_dst: alias[_src] for _src, _dst in copies if _src in alias and _dst not in alias}
        if not _added:
            break
        alias.update(_added)
    return alias


_stub_files = sorted(glob.glob(os.path.join(_root, "tests", "*.py"))
                     + glob.glob(os.path.join(_root, "tests", "smoke", "*.py"))   # the smoke suite
                     + glob.glob(os.path.join(_root, "tests", "unit", "*.py"))    # and this one
                     # every tool, the JS-coverage harness (tools/js_coverage/serve.py) among them
                     + [_t for _t in glob.glob(os.path.join(_root, "tools", "**", "*.py"), recursive=True)
                        if "node_modules" not in _t.split(os.sep)])
_stub_trees = {}
for _f in _stub_files:
    try:
        with open(_f, encoding="utf-8") as _stub_fh:
            _stub_trees[_f] = _ast_scan.parse(_stub_fh.read())
    except SyntaxError:
        continue


def _r14d_dotted_of(path):
    """`unit.part12` / `smoke.part01` for a part file, else None."""
    _rel = os.path.relpath(path, os.path.join(_root, "tests"))
    return _rel[:-3].replace(os.sep, ".") if _rel.startswith(("unit" + os.sep, "smoke" + os.sep)) else None


# To a fixed point: a part's aliases can be carried from a part that carried them in turn.
_stub_carry, _stub_alias_of = {}, {}
_stub_plans = {_f: _r14d_alias_plan(_t, _f) for _f, _t in _stub_trees.items()}    # each tree walked once
for _ in range(8):  # at most 8 rounds: it stops at the first that changes nothing
    _stub_alias_of = {_f: _r14d_plan_aliases(_p, _stub_carry) for _f, _p in _stub_plans.items()}
    _stub_next = {_r14d_dotted_of(_f): _al for _f, _al in _stub_alias_of.items() if _r14d_dotted_of(_f)}
    if _stub_next == _stub_carry:
        break
    _stub_carry = _stub_next
_r15d_mod_aliases_cache = {}


def _r15d_attr_module(dotted, attr):
    """The repository module `dotted.attr` names, else None.

    A submodule, or a module `dotted` imports under that name (`from panel.ops import system_ops
    as so`).
    """
    if _r14d_modfile(dotted + "." + attr):
        return dotted + "." + attr
    if dotted not in _r15d_mod_aliases_cache:
        with open(_r14d_modfile(dotted), encoding="utf-8") as _am_fh:
            _r15d_mod_aliases_cache[dotted] = _r14d_aliases(_ast_scan.parse(_am_fh.read()), {})
    return _r15d_mod_aliases_cache[dotted].get(attr)


def _r15d_stub_store(node):
    """(the object, the name) a stub store or `setattr(x, "lit", …)` sets, else (None, None)."""
    if isinstance(node, _ast_scan.Attribute) and isinstance(node.ctx, _ast_scan.Store):
        return node.value, node.attr
    _args = getattr(node, "args", None) or []
    if (isinstance(node, _ast_scan.Call) and getattr(node.func, "id", "") == "setattr"
            and len(_args) >= 2 and isinstance(getattr(_args[1], "value", None), str)):
        return _args[0], _args[1].value
    return None, None


def _r15d_stub_target(node, alias):
    """(module, name, text) a stub store or `setattr(x, "lit", …)` lands on, else None.

    A nested target (`_mon6.so.ufw_deny_ip = fake`) is followed through each module's own import
    bindings: a gate that read only `alias.name` skipped 113 of these (review 1011e), so renaming
    system_ops.ufw_deny_ip left that stub creating a new attribute while the real writer ran.
    """
    _obj, _name = _r15d_stub_store(node)
    if _obj is None:
        return None
    _chain = []
    while isinstance(_obj, _ast_scan.Attribute):
        _chain.insert(0, _obj.attr)
        _obj = _obj.value
    if not isinstance(_obj, _ast_scan.Name) or _obj.id not in alias:
        return None
    _mod = alias[_obj.id]
    for _a in _chain:
        _mod = _r15d_attr_module(_mod, _a)
        if _mod is None:
            return None        # a non-module object (a stand-in, a class): not a module stub
    return _mod, _name, ".".join([_obj.id] + _chain + [_name])


_stub_bad, _stub_seen, _stub_nested = [], 0, 0
_stub_builtins = set(dir(__import__("builtins")))
for _f, _tree in _stub_trees.items():
    _alias = _stub_alias_of[_f]
    for _n in _ast_scan.walk(_tree):
        _tgt = _r15d_stub_target(_n, _alias)
        if _tgt is None:
            continue
        _mod, _attr, _text = _tgt
        if _attr.startswith("__"):
            continue
        _stub_nested += _text.count(".") > 1 or isinstance(_n, _ast_scan.Call)
        # nosudo_runner plants _real_subprocess as a MARKER the module is meant not to have; it is
        # read back with getattr(..., None). That is the one legitimate case.
        if _attr == "_real_subprocess":
            continue
        _stub_seen += 1
        # A builtin planted as a module global (`SO.open = fake`) does take effect: the module's
        # globals are searched before builtins. That is a stub of a name the module uses.
        if _attr in _stub_builtins:
            continue
        if _attr not in _r14d_stub_names(_mod):
            _stub_bad.append("%s:%d %s (%s has no such name)"
                             % (os.path.basename(_f), _n.lineno, _text, _mod))
check("every stub is installed on a module that actually defines the name",
      _stub_seen >= 1000 and _stub_nested >= 100 and not _stub_bad,
      "%d stub assignments read (%d nested or by setattr); %s"
      % (_stub_seen, _stub_nested, "; ".join(sorted(set(_stub_bad))[:4])))
# The aliases are READ, not handed in: a hand-written map proved the resolver and never the reader.
_r15d_nest_ctl_al = _r14d_aliases(_ast_scan.parse(
    "import importlib as _il\n_m = _il.import_module('panel.services.monitoring')\n"
    "_x = __import__('importlib').import_module('panel.ops.system_ops')\n_H = _x\n_I = _H\n"
    "_s = _ilu.spec_from_loader('ph', _machinery.SourceFileLoader('ph', _helper_path))\n"
    "_ph = _ilu.module_from_spec(_s)\n_nm = _il.import_module('json')\n"
    "def _mk():\n    _s2 = _ilu.spec_from_file_location('ph', _helper_path)\n"
    "    _m2 = _ilu.module_from_spec(_s2)\n    return _m2\n_dbo = _mk()\n_dbc = _dbo\n"), {})
check("stub gate: an import_module() binding, a copy of an alias (and of a copy), a module "
      "loaded from tools/panel-helper and one a factory returns (and a copy of it) are all read as aliases (control)",
      _r15d_nest_ctl_al == {"_m": "panel.services.monitoring", "_x": "panel.ops.system_ops",
                            "_H": "panel.ops.system_ops", "_I": "panel.ops.system_ops",
                            "_ph": _R16D_HELPER_MOD, "_m2": _R16D_HELPER_MOD, "_dbo": _R16D_HELPER_MOD,
                            "_dbc": _R16D_HELPER_MOD}
      and "VERBS" in _r14d_stub_names(_R16D_HELPER_MOD)
      and "no_such_fn_xyz" not in _r14d_stub_names(_R16D_HELPER_MOD),
      repr(_r15d_nest_ctl_al))
# A script loaded by path, directly, through a name bound to its path, and through a loader
# function given the path as an argument (review 1012c: none was an alias).
_r18d_path_ctl_al = _r14d_aliases(_ast_scan.parse(
    "_P = os.path.join(_root, '.github', 'scripts', 'code_scanning_analyses.py')\n"
    "_s = _ilu.spec_from_file_location('csa', _P)\nCSA = _ilu.module_from_spec(_s)\n"
    "_R9 = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))\n"
    "def _ld(rel, name):\n    spec = _ilu.spec_from_file_location(name, os.path.join(_R9, *rel.split('/')))\n"
    "    mod = _ilu.module_from_spec(spec)\n    return mod\n"
    "_cg = _ld('.github/scripts/codacy_open_errors.py', 'cg')\n"
    "_J = os.path.join(_root, 'tools', 'js_coverage')\n"
    "def _jl(name):\n    s = _ilu.spec_from_file_location(name, os.path.join(_J, name + '.py'))\n"
    "    m = _ilu.module_from_spec(s)\n    return m\n_run = _jl('run')\n_tmp = _jl('no_such_script')\n"),
    {}, os.path.join(_root, "tests", "unit", "part99.py"))
_r18d_path_ctl = [_t[:2] for _n in _ast_scan.walk(_ast_scan.parse("CSA.read_rowsZZ = 1\nCSA.read_rows = 1\n"))
                  for _t in [_r15d_stub_target(_n, _r18d_path_ctl_al)] if _t]
check("stub gate: a repository script loaded by its path is an alias, directly, through a name and "
      "through a loader given the path; a misspelled stub through one is named (control)",
      _r18d_path_ctl_al == {"CSA": "path:.github/scripts/code_scanning_analyses.py",
                            "_cg": "path:.github/scripts/codacy_open_errors.py",
                            "_run": "path:tools/js_coverage/run.py"}
      and sorted(_r18d_path_ctl) == [("path:.github/scripts/code_scanning_analyses.py", "read_rows"),
                                     ("path:.github/scripts/code_scanning_analyses.py", "read_rowsZZ")]
      and "read_rows" in _r14d_stub_names("path:.github/scripts/code_scanning_analyses.py")
      and "read_rowsZZ" not in _r14d_stub_names("path:.github/scripts/code_scanning_analyses.py"),
      repr((_r18d_path_ctl_al, _r18d_path_ctl)))
# Every load by path is READ (review 1012d): one the reader could not follow was dropped without a
# word, so a misspelled stub through it went unchecked. Named here, so the next shape fails by name.
# (A load another reader resolves, such as the helper's by _r16d_helper_aliases, is read.)
_r19d_unread = ["%s: %s" % (os.path.relpath(_f, _root), _n) for _f, _t in _stub_trees.items()
                for _n in _r19d_unread_loads(_t, os.path.relpath(_f, _root).replace(os.sep, "/"))
                if _n not in _stub_alias_of[_f]]
check("stub gate: every module a suite or tool loads by its path is read as an alias",
      not _r19d_unread, "; ".join(_r19d_unread))
_r19d_unread_ctl_t = _ast_scan.parse(
    "from unit.part05 import _root as _root75\n"
    "_s = _ilu.spec_from_file_location('i', os.path.join(_root75, 'tools', 'i18n_scan.py'))\n"
    "_scan75 = _ilu.module_from_spec(_s)\n"
    "_s2 = _ilu.spec_from_file_location('w', where())\n_what = _ilu.module_from_spec(_s2)\n"
    "def _ld(rel):\n    _s3 = _ilu.spec_from_file_location('x', os.path.join(_R9, rel))\n"
    "    _m3 = _ilu.module_from_spec(_s3)\n    return _m3\n_two = _ld(other())\n"
    # review 1013a: inside a function that has parameters, an unreadable load and a loader's call
    # site are named too; a load built from the parameter (_ld's own, _ok's) is not.
    "def t(case):\n    s = _ilu.spec_from_file_location('x', where())\n    m = _ilu.module_from_spec(s)\n"
    "    three = _ld(other())\n    fine = _ld('tools/i18n_scan.py')\n"
    "def _ok(rel, *a):\n    s = _ilu.spec_from_file_location('y', os.path.dirname(os.path.join(_R9, rel)))\n"
    "    ok = _ilu.module_from_spec(s)\n    return ok\n"
    # review 1015a: a loader call that is not `name = loader(…)`, and a loader returning nothing.
    "_ld(other())\nobj.m = _ld(other())\n"
    "def u(case):\n    return _ld(other())\n"
    "def _st(rel):\n    s = _ilu.spec_from_file_location('z', os.path.join(_R9, rel))\n"
    "    m = _ilu.module_from_spec(s)\n    m.x = 1\n_st(other())\n_st('tools/i18n_scan.py')\n"
    # review 1015c: assigned, from a loader that returns something else.
    "ok = _st(other())\nfine2 = _st('tools/i18n_scan.py')\n")
check("stub gate: ...a root imported under another name is a root, and a load by a path it cannot "
      "work out is named, at its call site for a loader given the path (control)",
      _r14d_aliases(_r19d_unread_ctl_t, {}, os.path.join(_root, "tests", "unit", "part99.py"))
      == {"_scan75": "path:tools/i18n_scan.py", "fine": "path:tools/i18n_scan.py"}
      and _r19d_unread_loads(_r19d_unread_ctl_t, "tests/unit/part99.py")
      == ["_ld@20", "_ld@21", "_ld@23", "_st@28", "_st@30", "_two", "_what", "m", "three"],
      repr((_r14d_aliases(_r19d_unread_ctl_t, {}), _r19d_unread_loads(_r19d_unread_ctl_t, "tests/unit/part99.py"))))
_r15d_nest_ctl = [_r15d_stub_target(_n, _r15d_nest_ctl_al) for _n in _ast_scan.walk(_ast_scan.parse(
    "_m.so.ufw_deny_ipx = 1\nsetattr(_m.so, 'run_comandx', 1)\n_m.so.ufw_deny_ip = 1\n"))]
_r15d_nest_ctl = [_t for _t in _r15d_nest_ctl if _t]
check("stub gate: a nested `alias.mod.name` store and a setattr(…, \"name\") are resolved to the "
      "module they land on, and a misspelling through each is named (control)",
      [(_m, _a) for _m, _a, _ in _r15d_nest_ctl] == [("panel.ops.system_ops", "ufw_deny_ipx"),
                                                    ("panel.ops.system_ops", "run_comandx"),
                                                    ("panel.ops.system_ops", "ufw_deny_ip")]
      and "ufw_deny_ipx" not in _r14d_stub_names("panel.ops.system_ops")
      and "run_comandx" not in _r14d_stub_names("panel.ops.system_ops")
      and "ufw_deny_ip" in _r14d_stub_names("panel.ops.system_ops"),
      repr(_r15d_nest_ctl))
_stub_ctl_tree = _ast_scan.parse(
    "from panel.ops import system_ops as _zz\nimport panel.ops.ssh_manager._core as _cc\n"
    "from unit.part12 import _p9_core\n")
_stub_ctl_al = _r14d_aliases(_stub_ctl_tree, {"unit.part12": {"_p9_core": "panel.ops.ssh_manager._core"}})
check("stub gate: a `from panel… import mod`, an `import … as`, and a part's carried alias are all "
      "read, and a misspelled stub through each is named (control)",
      _stub_ctl_al == {"_zz": "panel.ops.system_ops", "_cc": "panel.ops.ssh_manager._core",
                       "_p9_core": "panel.ops.ssh_manager._core"}
      and "no_such_fn_xyz" not in _r14d_stub_names("panel.ops.system_ops")
      and "run_comand" not in _r14d_stub_names("panel.ops.ssh_manager._core")
      and {"run_command", "_core"} <= (_r14d_stub_names("panel.ops.ssh_manager._core")
                                       | _r14d_stub_names("panel.ops.ssh_manager")),
      repr(_stub_ctl_al))
_r41t_inst_tree = _ast_scan.parse("import sys\nimport app as _a\n_d = sys.modules['db_maintenance']\n"
                                   "_a.create_appx = 1\n_d.no_such_dbm_name = 1\n_a.create_app = 1\n")
_r41t_inst_al = _r14d_aliases(_r41t_inst_tree, {})
_r41t_inst_bad = [_t[2] for _t in (_r15d_stub_target(_n, _r41t_inst_al) for _n in _ast_scan.walk(_r41t_inst_tree))
                  if _t and _t[1] not in _r14d_stub_names(_t[0])]
check("stub gate: `import app` and sys.modules['db_maintenance'] (both in panel/install/) are read as "
      "aliases, and a misspelled stub through each is named (control)",
      _r41t_inst_al == {"_a": "app", "_d": "db_maintenance"}
      and sorted(_r41t_inst_bad) == ["_a.create_appx", "_d.no_such_dbm_name"],
      repr((_r41t_inst_al, _r41t_inst_bad)))
# The reader the gate stands on, against a module with a name in each place one can be bound.
_tn_dir = _tempfile.mkdtemp(prefix="toplevel-names-")
try:
    with open(os.path.join(_tn_dir, "m.py"), "w", encoding="utf-8") as _tn_fh:
        _tn_fh.write("import os.path as P\nA, B = 1, 2\n"
                     "try:\n    C = 1\nexcept Exception:\n    D = 1\nelse:\n    E = 1\n"
                     "finally:\n    F = 1\n"
                     "if P:\n    G = 1\nelse:\n    H = 1\n"
                     "with P:\n    import json as W\n"
                     "def fn():\n    INNER = 1\n")
    _tn_names = _module_toplevel_names(os.path.join(_tn_dir, "m.py"))
finally:
    _shutil.rmtree(_tn_dir, ignore_errors=True)
check("stub gate: a name bound in a top-level try, if or with is a module name (app.py's PANEL_COMMIT)",
      _tn_names >= set("PABCDEFGHW") and "fn" in _tn_names, repr(sorted(_tn_names)))
check("stub gate: ...and a name bound inside a function is not", "INNER" not in _tn_names,
      repr(sorted(_tn_names)))

# A stub helper that saves the original into a dict keyed by (module, name) has to keep the FIRST
# value it saw. `saved[(mod, name)] = getattr(mod, name)` re-saves on every call, so a name stubbed
# twice records the first STUB as "the original", and the restore leaves that stub in place for
# the rest of the run: smoke part06 left run_command a canned sudo refusal that way (review 1011e).
def _r15d_is_getattr(node):
    return isinstance(node, _ast_scan.Call) and getattr(node.func, "id", "") == "getattr"


def _r15d_resave_target(node):
    """The dict name `D[...] = getattr(...)` saves into, else None."""
    if not (isinstance(node, _ast_scan.Assign) and _r15d_is_getattr(node.value)):
        return None
    return next((_t.value.id for _t in node.targets if isinstance(_t, _ast_scan.Subscript)
                 and isinstance(_t.value, _ast_scan.Name)), None)


def _r15d_resaving_helpers(tree):
    """[(line, dict name)] for each `D[...] = getattr(...)` inside a function, and a count.

    The count is how many `D.setdefault(..., getattr(...))` saves the tree holds.
    """
    bad, good, seen = [], 0, set()
    for _fn in _ast_scan.walk(tree):
        if not isinstance(_fn, (_ast_scan.FunctionDef, _ast_scan.AsyncFunctionDef)):
            continue
        for _n in _ast_scan.walk(_fn):
            # Once each: a helper nested in another function was walked from both (review 1012a),
            # counting each save twice toward the floor.
            if id(_n) in seen:
                continue
            seen.add(id(_n))
            _d = _r15d_resave_target(_n)
            if _d is not None:
                bad.append((_n.lineno, _d))
            good += (isinstance(_n, _ast_scan.Call) and getattr(_n.func, "attr", "") == "setdefault"
                     and any(_r15d_is_getattr(_a) for _a in _n.args))
    return bad, good


_r15d_resave_bad, _r15d_resave_good = [], 0
for _f, _tree in _stub_trees.items():
    _b, _g = _r15d_resaving_helpers(_tree)
    _r15d_resave_good += _g
    _r15d_resave_bad += ["%s:%d %s" % (os.path.relpath(_f, _root), _l, _d) for _l, _d in _b]
check("stub helpers: a (module, name)-keyed save keeps the first value, not the last stub",
      _r15d_resave_good >= 9 and not _r15d_resave_bad,
      "%d setdefault saves; re-saving: %s" % (_r15d_resave_good, _r15d_resave_bad))
_r15d_resave_ctl = _r15d_resaving_helpers(_ast_scan.parse(
    "S = {}\ndef st(mod, name, fn):\n    S[(mod, name)] = getattr(mod, name)\n    setattr(mod, name, fn)\n"
    "def ok(mod, name, fn):\n    S.setdefault((mod, name), getattr(mod, name))\n"
    "def outer():\n    def inner(mod, name):\n        S.setdefault((mod, name), getattr(mod, name))\n"))
check("stub helpers: ...a re-saving helper is named, and a setdefault one is not, each counted once "
      "though nested (control)", _r15d_resave_ctl == ([(3, "S")], 2), repr(_r15d_resave_ctl))

# ── The installer must not build a SECOND panel beside an existing one ────────────────────────
# IS_UPDATE asks "is there an app.py and a unit file where I am about to install?" — but where that
# is has already been decided by how the script was invoked. Run as root it looks under the service
# user's home; run as yourself, under yours. Neither sees the other, so `sudo ./install.sh` on a
# host with a working per-user install found nothing, called it a fresh install, and would have
# built a parallel panel: its own user, service, database and port.
_inst_guard = open(os.path.join(_root, "install.sh"), encoding="utf-8").read()
check("install.sh: looks for an install in the OTHER service model before choosing one",
      "_other_install" in _inst_guard)
check("install.sh: that check runs BEFORE the mode decision, not after",
      _inst_guard.index("_other_install=") < _inst_guard.index('    RUN_AS_ROOT=1'))
check("install.sh: refuses rather than adopting the other install",
      "Refusing to build a parallel install." in _inst_guard)
# The service user's OWN directory must not trip it, or a root install could never update itself.
check("install.sh: skips the service user's own home when scanning for a per-user install",
      '[[ "${_u}" = "${SERVICE_USER}" ]] && continue' in _inst_guard)
# A stray checkout is not an install; requiring the unit file keeps the check specific.
check("install.sh: requires a user UNIT file, not just an app.py, to call it an install",
      ".config/systemd/user/linuxgsm-panel.service" in _inst_guard)

# ── `sudo linuxgsm-panel-recover` must not execute a panel-writable file ─────────────────────
# The installer prints it as the lockout remedy and README documents it, so it runs as ROOT. It
# was a symlink to ${PANEL_DIR}/recover.sh — inside the checkout, which install.sh chowns to the
# panel user — so a compromised panel rewrote it and waited for the operator to reach for the
# documented recovery command. recover.sh does drop to the service user before touching the
# database, but that is line 112: everything above it is root, and an attacker replaces the whole
# file anyway.
_rec = open(os.path.join(_root, "install.sh"), encoding="utf-8").read()
check("install.sh: the recovery command is installed through one shared function",
      "install_recovery_command() {" in _rec and _rec.count("install_recovery_command") >= 4)
check("install.sh: ...which takes recover.sh from the COMMIT, not the working tree (stage_panel_file "
      "goes through stage_root_source for both of its places)",
      "stage_panel_file recover.sh recover.sh" in _rec
      and 'stage_root_source "${MOVED_DIR}/$1" "$2" || stage_root_source "$1" "$2"' in _rec)
check("install.sh: ...installs it root-owned beside the helper",
      '-o root -g root -m 0755 "${stage}" "${HELPER_DIR}/recover.sh"' in _rec)
# The point of the whole change: no call site may still symlink into the checkout directly.
check("install.sh: no symlink points /usr/local/bin at the checkout's recover.sh",
      'ln -sf "${PANEL_DIR}/recover.sh"' not in _rec,
      "a call site still links straight into PANEL_DIR")

# ── The sudoers grant itself ──────────────────────────────────────────────────────────────────
# The whole point of the verb table. install.sh writes a NARROW grant when every root-owned piece
# is in place, and the wide one otherwise — because a host that has the new code but has not had
# install.sh re-run as root still falls back to `sudo bash -c '<verb as text>'`, and narrowing
# under it would break every privileged action rather than secure anything.
_inst = open(os.path.join(_root, "install.sh"), encoding="utf-8").read()
check("install.sh: the narrow grant reaches ROOT only through the helper",
      'ALL=(root) NOPASSWD: ${HELPER_DST}' in _inst)
# The second line, and why it is not a widening: about 45 sites drive a game account with
# `sudo -u <user> bash -c ...` — the file browser, the GMod content mounts, the cron writers, the
# install flows — and under a helper-only grant every one of them failed. This grants those, and
# only those: a Runas GROUP, whose membership install.sh and the gameuser-group verb control.
check("install.sh: ...and grants becoming a GAME account, scoped to the group",
      'ALL=(%${GAME_GROUP}) NOPASSWD: ALL' in _inst)
check("install.sh: ...and that group is never root — the Runas list names no user directly",
      'NOPASSWD: ALL' not in _inst.replace('ALL=(%${GAME_GROUP}) NOPASSWD: ALL', '')
      .replace('ALL=(ALL) NOPASSWD:ALL', ''))
check("install.sh: the group is synced before the grant that names it is written",
      -1 < _inst.find("sync_game_user_group\n") < _inst.find('ALL=(%${GAME_GROUP})')
      and "sync_game_user_group()" in _inst)
# A person's account must never land in a grant that lets the panel become them. The rule is a
# property of the home directory — a LinuxGSM instance or a Steam content tree — not a uid range.
check("install.sh: only homes with a LinuxGSM/Steam tree join the group",
      '[[ -d "${_gh}/lgsm/config-lgsm" ]] || [[ -d "${_gh}/serverfiles" ]]' in _inst)
check("install.sh: the narrow grant is conditional on the root-owned pieces being installed",
      '[[ "${HELPER_OK}" -eq 1 ]] && [[ "${ROOT_TOOLS_OK}" -eq 1 ]]' in _inst)
check("install.sh: still validates whichever grant it wrote with visudo",
      "visudo -cf /etc/sudoers.d/linuxgsm-panel" in _inst)

# ── …and the grant must never be WIDENED by the side it constrains ───────────────────────────
# HELPER_OK was set from `[ -f "${PANEL_DIR}/tools/panel-helper" ]`, a path the panel user owns.
# `git update-index --skip-worktree` makes a deletion survive the update's `git reset --hard`, so
# the panel user could delete that file, leave it deleted, and have this function replace the
# narrow rule with NOPASSWD:ALL. The grant now also asks whether the helper is actually INSTALLED.
check("install.sh: a failed REFRESH cannot widen a grant that is already narrow",
      "|| root_tools_present" in _inst)
check("install.sh: root_tools_present reads the installed destinations, not the checkout",
      'for f in "${HELPER_DST:-}" "${DBM_DST:-}" "${INSTALLER_DST:-}" "${PANEL_CONF:-}"' in _inst
      and "PANEL_DIR" not in _inst[_inst.index("root_tools_present() {"):_inst.index("write_sudoers_grant() {")])
_rtp_at = _inst.index("\nroot_tools_present() {\n") + 1
_rtp_fn = _inst[_rtp_at:_inst.index("\n}\n", _rtp_at) + 3]
_rtp_dir = _tempfile.mkdtemp(prefix="rtp-")


_RTP_NAMES = ("helper", "dbm", "installer", "panel.conf")


def _rtp_run(odd="", gone=False):
    """Run install.sh's root_tools_present over the four files -> its exit status.

    `stat` says root owns each, but the panel user owns the one named `odd`: one owner for all four
    could not tell a check of each file from a check of the first.
    """
    files = [os.path.join(_rtp_dir, n) for n in _RTP_NAMES]
    for f in files:
        open(f, "w").close()
    if gone:
        os.remove(files[1])
    env = dict(os.environ, HELPER_DST=files[0], DBM_DST=files[1], INSTALLER_DST=files[2], PANEL_CONF=files[3],
               RTP_ODD=os.path.join(_rtp_dir, odd) if odd else "")
    sh = ('stat() { [ "$1 $2" = "-c %U" ] || return 1; if [ "$3" = "$RTP_ODD" ]; then echo lgsmpanel; '
          'else echo root; fi; }\n' + _rtp_fn + "root_tools_present\n")
    return _sp.run(["bash", "-c", sh], env=env, capture_output=True, text=True, check=False).returncode  # nosec B603 B607


check("install.sh: and it requires each of them to be root-owned (run: any ONE of the four panel-owned is "
      "refused, a missing one too; a root-owned set passes)",
      [_rtp_run(n) for n in _RTP_NAMES] + [_rtp_run(gone=True), _rtp_run()] == [1, 1, 1, 1, 1, 0])
_shutil.rmtree(_rtp_dir, ignore_errors=True)

# ── Root's copy of a boundary file comes from the object store, not the working tree ──────────
# `git reset --hard` does NOT guarantee the working tree matches the commit: --skip-worktree
# exempts a path from it, and a smudge filter in .git/info/attributes rewrites the file DURING
# checkout. Both live in .git/, which is panel-owned, and _gitc runs git AS THE CHECKOUT OWNER.
# `git cat-file blob` reads the committed bytes and consults neither.
check("install.sh: the root-owned pieces are staged with git cat-file, not copied from the tree",
      '_gitc cat-file blob "HEAD:${rel}"' in _inst)
check("install.sh: staging lands in the root-owned HELPER_DIR, not a panel-writable path",
      'local rel="$1" out="${HELPER_DIR}/.stage-$2"' in _inst)

# ...but the OBJECT STORE is panel-owned too, and git trusts it. A replace ref, or a loose object
# written under the committed blob's name, makes `cat-file blob HEAD:<path>` return the panel's
# bytes while HEAD still names the real upstream commit; and a checkout with no .git was copied
# as-is. As root on a checkout the panel user has a hand in, a boundary file must come from ROOT'S
# OWN clone of REPO_URL, at the panel's HEAD only once that clone shows it is upstream.
#
# Run the real functions against real repositories. `id -u` says 0, and the files are this test
# user's, so the checkout reads as the panel user's, which is exactly the update-path condition.
import subprocess as _rs_sub
import zlib as _rs_zlib
import atexit
from shlex import quote as _rs_q


def _rs_git(*a, cwd=None, inp=None):
    # Without the developer's global or system git config (review 1017c lead: a global core.hooksPath
    # or url.*.insteadOf would act on these temp repos; the other fixtures here clear it the same way).
    return _rs_sub.run(["git", *a], cwd=cwd, input=inp, capture_output=True, text=True,
                       env=dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")).stdout.strip()


def _inst_shfn_raw(name):
    """One shell function out of install.sh, whole: its definition line to its closing brace."""
    _i = _inst.index("\n" + name + "() {\n") + 1
    return _inst[_i:_inst.index("\n}\n", _i) + 3]


_PLACEMENT_NAMES = ("MOVED_DIR", "_tree_file", "panel_file", "stage_panel_file")


def _inst_placement():
    """Return install.sh's own file-placement helpers, cut from install.sh.

    MOVED_DIR, _tree_file, panel_file and stage_panel_file: the root clean-up's readers find a
    moved root file through them.
    """
    _a = _inst.index('\nMOVED_DIR="panel/install"\n') + 1
    return _inst[_a:_inst.index('\nSRC=""\n', _a) + 1] + _inst_shfn_raw("stage_panel_file")


_STOP_NAMES = ("UPDATE_STOPS", "_stop_ids", "_stop_applies", "_apply_update_stop", "_signed_then_stop")


def _inst_stops():
    """Return install.sh's required-stop code, cut from install.sh.

    UPDATE_STOPS and its functions, with the first-parent test they call.
    """
    _a = _inst.index("\n# ── Required stops: releases an update may not skip") + 1
    return (_inst[_a:_inst.index("\n# Which commit an update moves this checkout TO", _a) + 1]
            + _inst_shfn_raw("_on_first_parent_line"))


# What _gitc calls on a root run to settle who owns the tree (CI runs the unit suite as root).
_GITC_NEEDS = ("_panel_ids", "_panel_cannot_write", "_r26a_fixed_target", "_panel_dir_fixed", "_r42i_tree_owner")


def _inst_shfn(name):
    """Return one shell function out of install.sh, whole.

    install.sh's file-placement helpers come first when its body uses them, its required-stop code
    when it applies a stop, and _gitc's owner helpers before _gitc: a function run on its own would
    otherwise call a name never defined.
    """
    _fn = _inst_shfn_raw(name)
    _pre = "".join(_inst_shfn_raw(n) for n in _GITC_NEEDS) if name == "_gitc" else ""
    if name not in _STOP_NAMES and any(n in _fn for n in ("_apply_update_stop", "_signed_then_stop")):
        _pre += _inst_placement() + _inst_stops()
    elif name not in _PLACEMENT_NAMES and any(n in _fn for n in _PLACEMENT_NAMES):
        _pre += _inst_placement()
    return _pre + _fn


def _pad_history(repo, env=None, n=4000):
    """n empty commits on `repo`'s checked-out branch (unborn or not), under everything a
    first-parent check below reads. Two ways of searching `rev-list --first-parent` fail a commit
    that IS on the line, and both need a long line to show:
      * `rev-list | grep -q` under pipefail: grep exits at the first match and rev-list dies of
        SIGPIPE writing the rest. 4,000 ids are 164 KB, over twice a pipe's 64 KiB, so with a match
        near the top rev-list is still blocked on a full pipe when grep exits — every time, not the
        8/100 measured at 12 lines.
      * a here-string, `grep <<< "$(rev-list ...)"`: bash writes one over 64 KiB to a temp file in
        $TMPDIR, so under _NOWRITE_TMP (below) it fails having read nothing — what a full or
        read-only /tmp does on a host. main's own line passes 64 KiB at about 1,600 commits."""
    _head = _rs_sub.run(["git", "-C", repo, "rev-parse", "--verify", "--quiet", "HEAD"],
                        capture_output=True, text=True, env=env).stdout.strip()
    _ref = _rs_sub.run(["git", "-C", repo, "symbolic-ref", "HEAD"], capture_output=True,
                       text=True, env=env).stdout.strip()
    _parts = []
    for _i in range(n):
        _parts.append("commit %s\ncommitter t <t@example.invalid> %d +0000\ndata 4\npad\n"
                      % (_ref, 1500000000 + _i))
        if _i == 0 and _head:
            _parts.append("from %s\n" % _head)
        _parts.append("\n")
    _rs_sub.run(["git", "-C", repo, "fast-import", "--quiet"], input="".join(_parts), text=True,
                capture_output=True, env=env, check=True)


# A TMPDIR bash ACCEPTS — it is writable, so bash does not fall back to /tmp — and cannot create a
# file in, having no search permission: to a here-string it is a full or read-only /tmp. (A plainly
# read-only directory would not do: bash skips a TMPDIR it cannot write and uses /tmp instead.)
# Nothing can be created in it, so removing it at exit needs only its parent's permission.
#
# ROOT ignores the mode: it writes into a 0200 directory like any other, so under uid 0 that TMPDIR
# takes a here-string after all, and the checks run under it could no longer tell a here-string from
# a stream (the three premise checks said so, and failed). Root gets /proc instead: faccessat() lets
# root "write" it (procfs is mounted read-write, and root overrides its mode), so bash accepts it,
# and procfs has no way to create a file, for root or anyone — bash reports "cannot create temp file
# for here-document". Measured on bash 5.1.16, 5.2.21 and 5.3.9 (Ubuntu 22.04, 24.04, 26.04) as
# uid 0. An unprivileged uid is refused W_OK on /proc and falls back to /tmp, which is why this is
# root's only. Whether it holds on the machine at hand is the premise below, which says which
# TMPDIR it tried.
if os.geteuid() == 0:
    _NOWRITE_TMP, _NOWRITE_TMP_OURS = "/proc", False
else:
    _NOWRITE_TMP, _NOWRITE_TMP_OURS = _tempfile.mkdtemp(prefix="tmpdir-nowrite-"), True
    os.chmod(_NOWRITE_TMP, 0o200)


def _rm_nowrite_tmp():
    if not _NOWRITE_TMP_OURS:
        return
    try:
        os.rmdir(_NOWRITE_TMP)
    except OSError:
        pass  # cleanup only


atexit.register(_rm_nowrite_tmp)


def _needs_tmpfile(repo, ref, env=None):
    """(premise) `repo`'s first-parent line from `ref` is over 128 KiB, and under _NOWRITE_TMP bash
    cannot write a here-string of it — so the checks run under it can tell a stream from either
    shape that fails."""
    _r = _rs_sub.run(["bash", "-c", ('l="$(git -C "$1" rev-list --first-parent "$2")"\n'
                                     '[ "${#l}" -gt 131072 ] || { echo "only ${#l} bytes"; exit 2; }\n'
                                     'cat <<< "$l" > /dev/null 2>&1 && { echo "here-string written"; exit 3; }\n'
                                     'exit 0\n'), "_", repo, ref],
                     capture_output=True, text=True, env=dict(env or os.environ, TMPDIR=_NOWRITE_TMP))
    return _r.returncode == 0, "rc=%s %s (euid %d, TMPDIR=%s)" % (
        _r.returncode, _r.stdout.strip(), os.geteuid(), _NOWRITE_TMP)


_rs_fns = (_inst_shfn("_gitc") + _inst_shfn("_on_first_parent_line")
           + _inst[_inst.index('ROOT_GIT="${HELPER_DIR}/.source.git"'):
                   _inst.index("\n}\n", _inst.index("stage_root_source() {")) + 3])
# Root's source floor has a load-bearing LINE: root stages only from a commit whose install.sh
# carries it, exactly, and deploy.yml ships only such an installer. Every installed copy looks for
# it in every newer commit, so it must never change — held here: the variable naming it quotes it,
# and it is in the file once, as a whole line, assigning the floor file every check reads.
_RS_FLOOR_M = re.search(r"^_ROOT_SRC_FLOOR_LINE='([^'\n]*)'$", _inst, re.M)
_RS_FLOOR_LINE = _RS_FLOOR_M.group(1) if _RS_FLOOR_M else "(no _ROOT_SRC_FLOOR_LINE in install.sh)"
check("install.sh: root's source floor line is exactly the one every enforcing installer carries",
      _RS_FLOOR_LINE == 'ROOT_SRC_FLOOR_FILE="${HELPER_DIR}/.source-floor"'
      and _inst.splitlines().count(_RS_FLOOR_LINE) == 1, _RS_FLOOR_LINE)
check("install.sh: ...and the built-in floor is e26a644, in full",
      re.search(r'^ROOT_SRC_FLOOR_SEED="e26a64417c7992a6d0a0de39e33437a1949efe7f"$', _inst, re.M)
      is not None)
_rs_sb = _tempfile.mkdtemp(prefix="rootsrc-")
try:
    _rs_up = os.path.join(_rs_sb, "upstream")
    os.makedirs(os.path.join(_rs_up, "tools"))
    _rs_git("init", "-q", "-b", "main", _rs_up)
    for _k, _v in (("user.email", "t@example.invalid"), ("user.name", "t"),
                   ("commit.gpgsign", "false")):
        _rs_git("config", _k, _v, cwd=_rs_up)
    with open(os.path.join(_rs_up, "tools", "panel-helper"), "w") as _f:
        _f.write("GOOD-HELPER\n")
    # An installer that enforces root's source floor: root stages only from a commit whose
    # install.sh carries that line (see the floor checks further down).
    with open(os.path.join(_rs_up, "install.sh"), "w") as _f:
        _f.write("#!/bin/bash\n%s\n" % _RS_FLOOR_LINE)
    _rs_git("add", "-A", cwd=_rs_up)
    _rs_git("commit", "-qm", "upstream", cwd=_rs_up)

    def _rs_case(name, tamper, roots=False, src=None, panel_user=None, script=None, seed=None,
                 env=None, up=None, branch="main", floor=None, floor_seed=None, run_env=None,
                 pre="", after=""):
        """Clone upstream as 'the panel's checkout', tamper with it, stage as 'root'.

        up: the upstream (default _rs_up); branch: DEFAULT_BRANCH, i.e. PANEL_BRANCH; floor: the
        contents of root's source floor file before the run (None: no file); floor_seed: the
        built-in floor (default: up's first commit — the real one, e26a644, is in no fixture);
        run_env: variables for the run (PANEL_SELF_UPDATE, SUDO_UID), over an environment with
        neither; pre / after: shell run before the fixture's functions are defined / after the
        staging. The floor file's contents after the run are printed as FLOOR=."""
        up = up or _rs_up
        d = os.path.join(_rs_sb, name)
        panel, helper = os.path.join(d, "panel"), os.path.join(d, "helper")
        os.makedirs(helper)
        if seed:
            seed(os.path.join(helper, ".source.git"))
        if floor is not None:
            with open(os.path.join(helper, ".source-floor"), "w") as _ff:
                _ff.write(floor)
        _rs_git("clone", "-q", "--no-hardlinks", up, panel)
        for _k, _v in (("user.email", "t@example.invalid"), ("user.name", "t"),
                       ("commit.gpgsign", "false")):
            _rs_git("config", _k, _v, cwd=panel)
        tamper(panel)
        if floor_seed is None:
            floor_seed = _rs_git("rev-list", "--max-parents=0", "HEAD", cwd=up).splitlines()[0]
        # Only a BARE `id -u` is root: `id -u <panel user>` must still name that user.
        # install.sh runs under `set -euo pipefail` (its line 2); so does this, or a pipe that dies of
        # SIGPIPE inside a check reads as the check passing.
        body = ("set -euo pipefail\n"
                "id() { [ \"$#\" -eq 1 ] && [ \"$1\" = -u ] && echo 0 || command id \"$@\"; }\n"
                "sudo() { [ \"$1\" = -u ] && shift 2; \"$@\"; }\n"
                "warn() { echo \"WARN $*\"; }\n"
                "H_SUDO=''\nPANEL_DIR=%s\nHELPER_DIR=%s\nREPO_URL=%s\nTRUSTED_BRANCH=main\n"
                "DEFAULT_BRANCH=%s\n"
                % (_rs_q(panel), _rs_q(helper), _rs_q("file://" + up), _rs_q(branch))
                + ("SRC=%s\nPANEL_USER=%s\nSCRIPT_PATH=%s\n"
                   % (_rs_q(src), _rs_q(panel_user),
                      _rs_q(script or os.path.join(src, "install.sh"))) if src else "")
                + pre
                + _rs_fns
                # The release-signature gate passes here: these checks are about WHICH commit root
                # stages from and where it reads it; part142 drives the gate. The signatures
                # refspec names a branch every fixture has, so root's one fetch still works.
                + "RELEASE_SIG_BRANCH=main\n_release_signed() { return 0; }\n"
                + "ROOT_SRC_FLOOR_SEED=%s\n" % _rs_q(floor_seed)
                + ("_checkout_is_roots() { return 0; }\n" if roots else "")
                + "_prepare_root_source\n"
                  "if s=\"$(stage_root_source tools/panel-helper panel-helper)\"; then\n"
                  "  echo \"STAGED=$(cat \"$s\")\"\nelse\n  echo STAGED-NOTHING\nfi\n"
                + after
                + "echo \"FLOOR=$(cat \"${ROOT_SRC_FLOOR_FILE}\" 2>/dev/null || echo NONE)\"\n")
        _env = {k: v for k, v in (env or os.environ).items()
                if k not in ("PANEL_SELF_UPDATE", "SUDO_UID", "SUDO_USER")}
        _env.update(run_env or {})
        r = _rs_sub.run(["bash", "-c", body], capture_output=True, text=True, env=_env)
        return r.stdout + r.stderr

    def _rs_replace_ref(panel):
        good = _rs_git("rev-parse", "HEAD:tools/panel-helper", cwd=panel)
        evil = _rs_git("hash-object", "-w", "--stdin", cwd=panel, inp="EVIL-HELPER\n")
        _rs_git("replace", "-f", good, evil, cwd=panel)

    def _rs_loose_shadow(panel):
        # Pack everything, then write a LOOSE object under the committed blob's name with other
        # content. git reads the loose one first and does not re-hash it.
        _rs_git("gc", "-q", "--prune=now", cwd=panel)
        good = _rs_git("rev-parse", "HEAD:tools/panel-helper", cwd=panel)
        payload = b"EVIL-HELPER\n"
        p = os.path.join(panel, ".git", "objects", good[:2], good[2:])
        os.makedirs(os.path.dirname(p), exist_ok=True)
        if os.path.exists(p):
            os.unlink(p)
        with open(p, "wb") as f:
            f.write(_rs_zlib.compress(b"blob %d\0" % len(payload) + payload))

    def _rs_no_git(panel):
        _shutil.rmtree(os.path.join(panel, ".git"))
        with open(os.path.join(panel, "tools", "panel-helper"), "w") as f:
            f.write("EVIL-HELPER\n")

    def _rs_local_commit(panel):
        with open(os.path.join(panel, "tools", "panel-helper"), "w") as f:
            f.write("LOCAL-HELPER\n")
        _rs_git("commit", "-qam", "local only", cwd=panel)

    # The attacks really do fool the panel's own git — otherwise the checks below prove nothing.
    _rs_probe = os.path.join(_rs_sb, "probe")
    _rs_git("clone", "-q", "--no-hardlinks", _rs_up, _rs_probe)
    _rs_replace_ref(_rs_probe)
    check("install.sh: (premise) a replace ref makes the panel's git return other bytes",
          _rs_git("cat-file", "blob", "HEAD:tools/panel-helper", cwd=_rs_probe) == "EVIL-HELPER")

    _rs_out = _rs_case("clean", lambda p: None)
    check("install.sh: root stages an untouched upstream checkout's helper (positive control)",
          "STAGED=GOOD-HELPER" in _rs_out, _rs_out[-300:])
    _rs_out = _rs_case("replace", _rs_replace_ref)
    check("install.sh: as root, a replace ref in the panel's .git does not reach the staged helper",
          "STAGED=GOOD-HELPER" in _rs_out and "EVIL" not in _rs_out, _rs_out[-300:])
    _rs_out = _rs_case("loose", _rs_loose_shadow)
    check("install.sh: ...nor does a loose object shadowing the committed blob",
          "STAGED=GOOD-HELPER" in _rs_out and "EVIL" not in _rs_out, _rs_out[-300:])
    _rs_out = _rs_case("nogit", _rs_no_git)
    check("install.sh: ...and deleting .git no longer makes root copy the tree",
          "STAGED-NOTHING" in _rs_out and "EVIL" not in _rs_out, _rs_out[-300:])
    # The refusal is cached and shared by every caller, so it must not name files it did not try:
    # a fresh install once asked it for recover.sh alone and was told the helper — placed seconds
    # earlier — "was NOT refreshed".
    check("install.sh: ...and the refusal does not claim the helper was left unrefreshed",
          "WARN" in _rs_out and "privileged helper" not in _rs_out, _rs_out[-300:])
    # Root's clone is kept between runs, and the panel's branch switcher changes which branch it
    # fetches. A ref left by an earlier branch whose name is a directory of the new one (`fix`, then
    # `fix/x`, or `main/x` then `main` as here) made git refuse the fetch on every later run, so
    # the helper was never refreshed again.
    def _rs_seed_branch_ref(git_dir):
        _rs_git("init", "-q", "--bare", git_dir)
        _rs_git("--git-dir", git_dir, "fetch", "-q", "--no-tags", "file://" + _rs_up,
                "+refs/heads/main:refs/remotes/origin/main/x")
    _rs_probe = os.path.join(_rs_sb, "dfprobe.git")
    _rs_seed_branch_ref(_rs_probe)
    check("install.sh: (premise) a ref under a branch-named directory blocks a fetch into it",
          _rs_sub.run(["git", "--git-dir", _rs_probe, "fetch", "-q", "--no-tags",
                       "file://" + _rs_up, "+refs/heads/main:refs/remotes/origin/main"],
                      capture_output=True).returncode != 0)
    _rs_out = _rs_case("branchref", lambda p: None, seed=_rs_seed_branch_ref)
    check("install.sh: a ref left in root's clone by an earlier branch does not block the fetch",
          "STAGED=GOOD-HELPER" in _rs_out and "Could not fetch" not in _rs_out, _rs_out[-300:])
    _rs_out = _rs_case("local", _rs_local_commit)
    check("install.sh: a HEAD that is not on upstream's branch is refused, and says so",
          "STAGED-NOTHING" in _rs_out and "LOCAL-HELPER" not in _rs_out
          and "not on file://" in _rs_out, _rs_out[-300:])
    # ...while a checkout that is ROOT'S OWN (a fresh install from an operator's clone, before the
    # chown) is still read directly, local commits and all.
    _rs_out = _rs_case("rootowned", _rs_local_commit, roots=True)
    check("install.sh: a checkout that is entirely root's is still staged from its own HEAD",
          "STAGED=LOCAL-HELPER" in _rs_out, _rs_out[-300:])

    # ...and a root UPDATE from the operator's own tree (`sudo bash install.sh` in a clone or an
    # unpacked tarball, SRC != PANEL_DIR) stages from THAT tree. Root's clone refused it — no .git,
    # a local or feature-branch commit, no network — so the panel code was updated while the
    # helper, db_maintenance and the installer stayed old, and a host still on the wide grant could
    # never be narrowed. fetch_code copies exactly that working tree into the checkout, and the
    # operator chose it as root, so refusing it protected nothing.
    #
    # "The panel user" is an account that owns none of it, except where the case says otherwise.
    import pwd as _rs_pwd
    _rs_me = _rs_pwd.getpwuid(os.getuid()).pw_name
    _rs_other = None
    for _n in ("nobody", "daemon", "bin"):
        try:
            if _n != _rs_me:
                _rs_pwd.getpwnam(_n)
                _rs_other = _n
                break
        except KeyError:
            continue
    check("install.sh: (premise) there is an account to play a panel user that owns nothing here",
          _rs_other is not None)

    def _rs_srctree(name, helper_text="SRC-HELPER\n", parent=None):
        t = os.path.join(parent or _rs_sb, name + "-src")
        os.makedirs(os.path.join(t, "tools"))
        for _fn in ("app.py", "install.sh"):
            open(os.path.join(t, _fn), "w").close()
        with open(os.path.join(t, "tools", "panel-helper"), "w") as f:
            f.write(helper_text)
        return t

    _rs_out = _rs_case("srctree", _rs_no_git, src=_rs_srctree("srctree"), panel_user=_rs_other)
    check("install.sh: a root update from the operator's tree stages the helper from that tree",
          "STAGED=SRC-HELPER" in _rs_out and "EVIL" not in _rs_out, _rs_out[-300:])
    # Refusals: the panel user must not be able to nominate the tree root reads. The tree counts
    # only while root is running ITS install.sh: the self-update verb runs the root-owned copy with
    # its working directory in the checkout, wherever the panel user makes that lead.
    _rs_out = _rs_case("srcself", _rs_no_git, src=_rs_srctree("srcself"), panel_user=_rs_other,
                       script=os.path.join(_rs_sb, "srcself", "helper", "install.sh"))
    check("install.sh: ...but not while the installer running is not that tree's own",
          "STAGED-NOTHING" in _rs_out and "SRC-HELPER" not in _rs_out, _rs_out[-300:])
    _rs_out = _rs_case("srcpanel", _rs_no_git, src=_rs_srctree("srcpanel"), panel_user=_rs_me)
    check("install.sh: ...but not from a tree the panel user owns",
          "STAGED-NOTHING" in _rs_out and "SRC-HELPER" not in _rs_out, _rs_out[-300:])
    _rs_t = _rs_srctree("srcworld")
    # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions -- world-writable on purpose, in this test's temp dir
    os.chmod(os.path.join(_rs_t, "tools"), 0o777)  # nosec B103 - world-writable on purpose, in this test's temp dir
    _rs_out = _rs_case("srcworld", _rs_no_git, src=_rs_t, panel_user=_rs_other)
    check("install.sh: ...nor through a directory anyone can write",
          "STAGED-NOTHING" in _rs_out and "SRC-HELPER" not in _rs_out, _rs_out[-300:])
    # ...nor from a tree in a directory the panel user could swap it out of.
    _rs_par = os.path.join(_rs_sb, "srcparent-dir")
    os.makedirs(_rs_par)
    # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions -- world-writable on purpose, in this test's temp dir
    os.chmod(_rs_par, 0o777)  # nosec B103 - world-writable on purpose, in this test's temp dir
    _rs_out = _rs_case("srcparent", _rs_no_git, src=_rs_srctree("srcparent", parent=_rs_par),
                       panel_user=_rs_other)
    check("install.sh: ...nor from a tree whose parent directory anyone can write",
          "STAGED-NOTHING" in _rs_out and "SRC-HELPER" not in _rs_out, _rs_out[-300:])
    # A tree the panel user owns cannot vouch for itself through links to root's own files: judged
    # after following links, `app.py -> /etc/passwd` resolved somewhere root-owned, and the
    # "helper" staged was /etc/passwd.
    check("install.sh: (premise) /etc/passwd is root's, in a root-owned directory",
          os.stat("/etc/passwd").st_uid == 0 and os.stat("/etc").st_uid == 0)
    _rs_t = _rs_srctree("srcvouch")
    for _rel in ("app.py", os.path.join("tools", "panel-helper")):
        os.unlink(os.path.join(_rs_t, _rel))
        os.symlink("/etc/passwd", os.path.join(_rs_t, _rel))
    _rs_out = _rs_case("srcvouch", _rs_no_git, src=_rs_t, panel_user=_rs_me)
    check("install.sh: ...nor from a panel-owned tree whose files link to root-owned ones",
          "STAGED-NOTHING" in _rs_out and "root:" not in _rs_out, _rs_out[-300:])
    # The checkout itself by another spelling (a symlinked home, or a link the panel user put in
    # place of ${PANEL_DIR}) is not the operator's tree, whoever owns it.
    _rs_t = os.path.join(_rs_sb, "srcsame-link")
    os.symlink(os.path.join(_rs_sb, "srcsame", "panel"), _rs_t)
    _rs_out = _rs_case("srcsame", _rs_no_git, src=_rs_t, panel_user=_rs_other)
    check("install.sh: ...nor from the checkout itself reached by another path",
          "STAGED-NOTHING" in _rs_out and "EVIL" not in _rs_out, _rs_out[-300:])
    # Positive control for that: SRC is resolved, so an operator's tree reached through a link is
    # still the operator's tree.
    _rs_t = os.path.join(_rs_sb, "srcvia-link")
    os.symlink(_rs_srctree("srcvia"), _rs_t)
    _rs_out = _rs_case("srcvia", _rs_no_git, src=_rs_t, panel_user=_rs_other)
    check("install.sh: an operator's tree reached through a link is still staged from",
          "STAGED=SRC-HELPER" in _rs_out, _rs_out[-300:])
    # No symlink on the way down to the file is followed: here one lands in a world-writable
    # directory.
    _rs_t = _rs_srctree("srclink")
    _rs_drop = os.path.join(_rs_sb, "drop")
    os.makedirs(_rs_drop)
    # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions -- world-writable on purpose, in this test's temp dir
    os.chmod(_rs_drop, 0o777)  # nosec B103 - world-writable on purpose, in this test's temp dir
    with open(os.path.join(_rs_drop, "helper"), "w") as _f:
        _f.write("DROPPED-HELPER\n")
    os.unlink(os.path.join(_rs_t, "tools", "panel-helper"))
    os.symlink(os.path.join(_rs_drop, "helper"), os.path.join(_rs_t, "tools", "panel-helper"))
    _rs_out = _rs_case("srclink", _rs_no_git, src=_rs_t, panel_user=_rs_other)
    check("install.sh: ...nor through a symlink that lands somewhere the panel user can write",
          "STAGED-NOTHING" in _rs_out and "DROPPED-HELPER" not in _rs_out, _rs_out[-300:])

    # "On upstream's branch" is its FIRST-PARENT line. A pull request merged with a merge commit
    # brings all its commits into the branch's ancestry — here E, whose helper change was reverted
    # before the merge. The branch was never at E; a checkout there is not on it, and root stages
    # nothing from it. The merge commit itself is on the line (positive control).
    _pad_history(_rs_up)
    _rs_git("checkout", "-q", "-b", "pr", cwd=_rs_up)
    with open(os.path.join(_rs_up, "tools", "panel-helper"), "w") as _f:
        _f.write("INTERMEDIATE-HELPER\n")
    _rs_git("commit", "-qam", "E: intermediate", cwd=_rs_up)
    _rs_e = _rs_git("rev-parse", "HEAD", cwd=_rs_up)
    with open(os.path.join(_rs_up, "tools", "panel-helper"), "w") as _f:
        _f.write("GOOD-HELPER\n")
    _rs_git("commit", "-qam", "F: E reverted", cwd=_rs_up)
    _rs_git("checkout", "-q", "main", cwd=_rs_up)
    _rs_git("merge", "-q", "--no-ff", "-m", "M: merge the pull request", "pr", cwd=_rs_up)
    _rs_git("branch", "-q", "-D", "pr", cwd=_rs_up)
    _rs_fp_premise = _rs_sub.run(["git", "-C", _rs_up, "merge-base", "--is-ancestor", _rs_e,
                                  "main"], capture_output=True).returncode == 0
    # Both run over 4,000 first-parent commits with a TMPDIR bash cannot write (see _pad_history):
    # the merge commit is at the top of that line, where a `grep -q` pipe or a here-string fails.
    _rs_tmp_ok, _rs_tmp_why = _needs_tmpfile(_rs_up, "main")
    check("install.sh: (premise) root's first-parent check runs over a line a here-string cannot "
          "hold under the harness's TMPDIR", _rs_tmp_ok, _rs_tmp_why)
    _rs_nowrite = dict(os.environ, TMPDIR=_NOWRITE_TMP)
    _rs_out = _rs_case("fp-merge", lambda p: None, env=_rs_nowrite)
    check("install.sh: root stages from a merge commit on upstream's branch (positive control)",
          "STAGED=GOOD-HELPER" in _rs_out, _rs_out[-300:])
    _rs_out = _rs_case("fp-side", lambda p: _rs_git("reset", "-q", "--hard", _rs_e, cwd=p),
                       env=_rs_nowrite)
    check("install.sh: ...but not from a commit that branch reaches only through a merge",
          _rs_fp_premise and "STAGED-NOTHING" in _rs_out and "INTERMEDIATE" not in _rs_out
          and "not on file://" in _rs_out, "E an ancestor=%s; %s" % (_rs_fp_premise,
                                                                     _rs_out[-300:]))

    # ── Root's source floor, and who chooses the branch ────────────────────────────────────────
    # Every commit main was ever at is on its first-parent line, and the panel moves its own HEAD.
    # So a compromised panel reset its checkout to an OLD commit of main and called
    # panel-self-update: root accepted it, and installed that commit's installer root-owned. One from
    # before e26a644 read the helper out of the panel-owned .git, where a planted replace ref then
    # became the helper root installs. And PANEL_BRANCH, which the panel passes through the same
    # verb, chose the branch root verified against — so any pushed branch chose the helper.
    #
    # A main of its own, oldest first:
    #   R  below the seed, but carrying the floor's line (artificially), so only the seed refuses it
    #   S  the seed (e26a644's role): no line, like e26a644 itself
    #   C  after the seed, before the floor existed: no line
    #   F  the first commit whose installer enforces the floor
    #   M, T  later commits of main; T is the tip. Between them a pull request is merged with a
    #         merge commit, and E, its intermediate commit, is in main's ancestry but not its line
    # and three branches: `evil` on T, `old` forked from F, and `below` (see there).
    _fl_up = os.path.join(_rs_sb, "floor-upstream")
    os.makedirs(os.path.join(_fl_up, "tools"))
    _rs_git("init", "-q", "-b", "main", _fl_up)
    for _k, _v in (("user.email", "t@example.invalid"), ("user.name", "t"),
                   ("commit.gpgsign", "false")):
        _rs_git("config", _k, _v, cwd=_fl_up)

    # The line near the TOP of a long installer (the real one is well over 128 KiB): a check that
    # reads it with `grep -q` in a pipe stops at the match, the writer dies of SIGPIPE on the rest,
    # and under pipefail the line reads as missing exactly when it is there.
    def _fl_commit(helper_text, enforces, msg):
        with open(os.path.join(_fl_up, "tools", "panel-helper"), "w") as _ff:
            _ff.write(helper_text + "\n")
        with open(os.path.join(_fl_up, "install.sh"), "w") as _ff:
            _ff.write("#!/bin/bash\n" + ("%s\n" % _RS_FLOOR_LINE if enforces else "")
                      + "# padding\n" * 20000)
        _rs_git("add", "-A", cwd=_fl_up)
        _rs_git("commit", "-qm", msg, cwd=_fl_up)
        return _rs_git("rev-parse", "HEAD", cwd=_fl_up)

    _fl = {}
    _fl["R"] = _fl_commit("R-HELPER", True, "R: below the seed")
    _fl["S"] = _fl_commit("S-HELPER", False, "S: the seed")
    _fl["C"] = _fl_commit("PRE-FLOOR-HELPER", False, "C: before the floor existed")
    _fl["F"] = _fl_commit("F-HELPER", True, "F: the floor exists")
    _fl["M"] = _fl_commit("MID-HELPER", True, "M")
    # A pull request merged with a merge commit: E is in main's ancestry, never on its line.
    _rs_git("checkout", "-q", "-b", "pr", cwd=_fl_up)
    _fl["E"] = _fl_commit("SIDE-HELPER", True, "E: a pull request's intermediate commit")
    _fl_commit("MID-HELPER", True, "E reverted")
    _rs_git("checkout", "-q", "main", cwd=_fl_up)
    _rs_git("merge", "-q", "--no-ff", "-m", "merge the pull request", "pr", cwd=_fl_up)
    _rs_git("branch", "-q", "-D", "pr", cwd=_fl_up)
    _fl["T"] = _fl_commit("TIP-HELPER", True, "T: the tip")
    _rs_git("checkout", "-q", "-b", "evil", cwd=_fl_up)
    _fl["evil"] = _fl_commit("BRANCH-HELPER", True, "a branch the panel names")
    _rs_git("checkout", "-q", "-b", "old", _fl["F"], cwd=_fl_up)
    _fl["old"] = _fl_commit("OLD-BRANCH-HELPER", True, "an operator's branch, forked below T")
    _rs_git("checkout", "-q", "main", cwd=_fl_up)

    def _fl_case(name, at, **kw):
        return _rs_case(name, lambda p: _rs_git("reset", "-q", "--hard", _fl[at], cwd=p),
                        up=_fl_up, floor_seed=_fl["S"], **kw)

    def _fl_floor(out):
        return (re.findall(r"^FLOOR=(.*)$", out, re.M) or ["?"])[-1]

    _fl_out = _fl_case("fl-tip", "T")
    check("root floor: the tip of main is staged from (positive control)",
          "STAGED=TIP-HELPER" in _fl_out, _fl_out[-300:])
    check("root floor: ...and the floor is raised to it",
          _fl_floor(_fl_out) == _fl["T"], _fl_out[-300:])
    # The review's rollback: HEAD reset to a commit of main from before the seed.
    _fl_out = _fl_case("fl-rollback", "R")
    check("root floor: a checkout reset below the seed (no floor file yet) is refused, and says so",
          "STAGED-NOTHING" in _fl_out and "R-HELPER" not in _fl_out
          and "older than root's source floor %s" % _fl["S"] in _fl_out and _fl_floor(_fl_out) == "NONE",
          _fl_out[-300:])
    # After the seed, but from before the floor existed: its installer ignores the floor, so staged
    # root-owned it would take the host back below the seed on the next run. No floor file, so the
    # seed alone would let it through; the installer's own line refuses it.
    _fl_out = _fl_case("fl-prefloor", "C")
    check("root floor: a commit whose installer predates the floor is refused (the seed passes it)",
          "STAGED-NOTHING" in _fl_out and "PRE-FLOOR-HELPER" not in _fl_out
          and "predates root's source floor" in _fl_out, _fl_out[-300:])
    # The floor file, recorded by an earlier run at T: M carries the line and is on main, so only
    # the floor refuses it.
    _fl_out = _fl_case("fl-below", "M", floor=_fl["T"] + "\n")
    check("root floor: a commit of main below the recorded floor is refused, and says so",
          "STAGED-NOTHING" in _fl_out and "MID-HELPER" not in _fl_out
          and "older than root's source floor %s" % _fl["T"] in _fl_out, _fl_out[-300:])
    check("root floor: ...and the floor stays where it was",
          _fl_floor(_fl_out) == _fl["T"], _fl_out[-300:])
    _fl_out = _fl_case("fl-forward", "T", floor=_fl["M"] + "\n")
    check("root floor: a newer commit is staged, and the floor moves up to it",
          "STAGED=TIP-HELPER" in _fl_out and _fl_floor(_fl_out) == _fl["T"], _fl_out[-300:])
    # The writer itself never lowers it: root_source_commit refuses a lower commit before asking,
    # so this is the only way to see the rule the writer holds on its own.
    _fl_out = _fl_case("fl-lower", "T", floor=_fl["T"] + "\n",
                       after='_raise_source_floor %s && echo RAISED || echo NOT-RAISED\n' % _fl["M"])
    check("root floor: raising it to an older commit leaves it where it was",
          "NOT-RAISED" in _fl_out and _fl_floor(_fl_out) == _fl["T"], _fl_out[-300:])
    # A floor file that is not one commit id is not "no floor": the seed would lower it.
    _fl_out = _fl_case("fl-garbage", "T", floor="not a commit\n")
    check("root floor: an unreadable floor file stops root staging, and says what to do",
          "STAGED-NOTHING" in _fl_out and "not a single commit id" in _fl_out
          and _fl_floor(_fl_out) == "not a commit", _fl_out[-300:])
    # A floor from another repository's history (the installer now points elsewhere) is named as
    # that, not as "older than": nothing here is older than a commit this history does not have.
    _fl_out = _fl_case("fl-foreign", "T", floor="0123456789abcdef" * 2 + "01234567\n")
    check("root floor: a floor this repository does not have stops root staging, and says why",
          "STAGED-NOTHING" in _fl_out and "is not in file://" in _fl_out
          and "older than" not in _fl_out, _fl_out[-300:])

    # WHO CHOSE THE BRANCH. The helper's panel-self-update verb marks its runs PANEL_SELF_UPDATE=1;
    # then root verifies against main whatever PANEL_BRANCH says, and withholds its pieces on any
    # other branch.
    _fl_out = _fl_case("fl-panel-branch", "evil", branch="evil",
                       run_env={"PANEL_SELF_UPDATE": "1"})
    check("root branch: a self-update the panel started on another branch stages nothing, and says "
          "how to take it on purpose",
          "STAGED-NOTHING" in _fl_out and "BRANCH-HELPER" not in _fl_out
          and "The panel started this update on its branch 'evil'" in _fl_out
          and "cd / && sudo PANEL_BRANCH=evil bash %s/install.sh"
          % os.path.join(_rs_sb, "fl-panel-branch", "helper") in _fl_out, _fl_out[-400:])
    _fl_out = _fl_case("fl-panel-main", "T", run_env={"PANEL_SELF_UPDATE": "1"})
    check("root branch: ...while one it started on main is staged from (positive control)",
          "STAGED=TIP-HELPER" in _fl_out, _fl_out[-300:])
    # A helper from before PANEL_SELF_UPDATE, running a newer installer: sudo's SUDO_UID names the
    # panel's own account, and the panel cannot change it.
    _fl_out = _fl_case("fl-panel-sudo", "evil", branch="evil",
                       pre="PANEL_USER=%s\n" % _rs_q(_rs_me),
                       run_env={"SUDO_UID": str(os.getuid())})
    check("root branch: ...and so does one sudo says the panel's own account started",
          "STAGED-NOTHING" in _fl_out and "BRANCH-HELPER" not in _fl_out
          and "The panel started this update" in _fl_out, _fl_out[-400:])
    _fl_out = _fl_case("fl-operator-sudo", "evil", branch="evil",
                       pre="PANEL_USER=%s\n" % _rs_q(_rs_other),
                       run_env={"SUDO_UID": str(os.getuid())})
    check("root branch: an operator's own sudo (another account) still chooses the branch",
          "STAGED=BRANCH-HELPER" in _fl_out, _fl_out[-400:])
    # The operator testing a branch as root (`sudo PANEL_BRANCH=x bash <installer>`, a root login):
    # root follows it — and does not raise the floor to it, or main would be below it for good.
    _fl_out = _fl_case("fl-operator-branch", "evil", branch="evil", floor=_fl["T"] + "\n")
    check("root branch: an operator's run on a branch stages from that branch",
          "STAGED=BRANCH-HELPER" in _fl_out, _fl_out[-300:])
    check("root branch: ...and leaves the floor on main",
          _fl_floor(_fl_out) == _fl["T"], _fl_out[-300:])
    # ...including a branch forked BELOW the floor: its tip is what the operator chose.
    _fl_out = _fl_case("fl-operator-old", "old", branch="old", floor=_fl["T"] + "\n")
    check("root branch: an operator's branch forked below the floor is staged from at its tip",
          "STAGED=OLD-BRANCH-HELPER" in _fl_out and _fl_floor(_fl_out) == _fl["T"],
          _fl_out[-300:])
    # ...but not any other commit of it: below the tip, its first-parent line is main's history,
    # and the panel moves its HEAD while the operator's run is going.
    _fl_out = _fl_case("fl-operator-below", "F", branch="old", floor=_fl["T"] + "\n")
    check("root branch: ...but not a commit below that tip (main's old history, reached via the "
          "branch)", "STAGED-NOTHING" in _fl_out and "older than root's source floor %s" % _fl["T"] in _fl_out,
          _fl_out[-300:])

    # A fresh install stages from root's own checkout, without root_source_commit; it records the
    # floor itself, at the checkout's commit, when root's clone shows that on main.
    _fl_out = _fl_case("fl-fresh", "M", roots=True, after="_record_own_source_floor\n")
    check("root floor: a fresh install records its checkout's commit of main as the floor",
          "STAGED=MID-HELPER" in _fl_out and _fl_floor(_fl_out) == _fl["M"], _fl_out[-300:])
    _fl_out = _fl_case("fl-fresh-branch", "evil", roots=True, after="_record_own_source_floor\n")
    check("root floor: ...but not a commit that is not on main",
          "STAGED=BRANCH-HELPER" in _fl_out and _fl_floor(_fl_out) == "NONE", _fl_out[-300:])
    # ...even one root's own clone already HOLDS — an operator's earlier run on that branch fetched
    # it there, and it descends from the floor. The case above passes on the commit being absent
    # from root's clone alone; here only the first-parent test keeps it from becoming the floor.
    _fl_out = _fl_case("fl-fresh-branch-known", "evil", roots=True,
                       after='${H_SUDO:-} test -d "${ROOT_GIT}" || _rootgit init --quiet --bare\n'
                             '_rootgit fetch --quiet --no-tags "${REPO_URL}" '
                             '"+refs/heads/evil:refs/root-src/earlier" >/dev/null 2>&1 '
                             '&& echo ROOT-HOLDS-EVIL\n_record_own_source_floor\n')
    check("root floor: ...not even one root's own clone already holds from an earlier branch run",
          "ROOT-HOLDS-EVIL" in _fl_out and _fl_floor(_fl_out) == "NONE", _fl_out[-300:])
    # ...nor one main holds only through a merge's second parent: root's clone has it, and it
    # descends from the floor, so only the first-parent test stops it becoming the floor.
    _fl_e_premise = _rs_sub.run(["git", "-C", _fl_up, "merge-base", "--is-ancestor", _fl["E"],
                                 "main"], capture_output=True).returncode == 0
    _fl_out = _fl_case("fl-fresh-side", "E", roots=True, after="_record_own_source_floor\n")
    check("root floor: ...nor a commit main reaches only through a merge",
          _fl_e_premise and "STAGED=SIDE-HELPER" in _fl_out and _fl_floor(_fl_out) == "NONE",
          "E an ancestor of main=%s; %s" % (_fl_e_premise, _fl_out[-300:]))
    _fl_out = _fl_case("fl-fresh-lower", "M", roots=True, floor=_fl["T"] + "\n",
                       after="_record_own_source_floor\n")
    check("root floor: ...nor one below the floor already recorded",
          _fl_floor(_fl_out) == _fl["T"], _fl_out[-300:])
    # ...and it records nothing from a checkout that is not entirely root's: root runs git in that
    # checkout only because nobody else can write any of it (_checkout_is_roots — the REAL one here,
    # on a fixture the test user owns). root_source_commit, reached by the staging above on this
    # path, raises the floor to M itself, so the file is removed first: only
    # _record_own_source_floor could write it back.
    _fl_out = _fl_case("fl-fresh-notroots", "M", roots=False,
                       after='rm -f "${ROOT_SRC_FLOOR_FILE}"\n_record_own_source_floor\n')
    check("root floor: ...nor from a checkout that is not all root's (root runs no git in it)",
          "STAGED=MID-HELPER" in _fl_out and _fl_floor(_fl_out) == "NONE", _fl_out[-300:])
finally:
    _shutil.rmtree(_rs_sb, ignore_errors=True)
# ...and install_root_tools records it: the function above is only half the rule.
_irt_i = _inst.find("install_root_tools() {")
_irt = _inst[_irt_i:_inst.find("\n}\n", _irt_i)] if _irt_i != -1 else ""
check("install.sh: install_root_tools records the floor for a fresh install, once the helper landed",
      '\n    [[ "${HELPER_OK}" -eq 1 ]] && _record_own_source_floor\n' in _irt, _irt[-400:])

# The helper's panel-self-update is what marks a run as the panel's. The marker is set on the
# environment the helper BUILDS, after copying its own, so nothing the panel hands sudo removes it —
# and install.sh must read the same name.
_su_env = _helper._self_update_env("-", "evil")
_su_env_blank = None
_su_saved = os.environ.get("PANEL_SELF_UPDATE")
try:
    os.environ["PANEL_SELF_UPDATE"] = ""
    _su_env_blank = _helper._self_update_env("-", "-")
finally:
    if _su_saved is None:
        os.environ.pop("PANEL_SELF_UPDATE", None)
    else:
        os.environ["PANEL_SELF_UPDATE"] = _su_saved
check("helper self-update: the installer's environment marks the run as the panel's",
      _su_env.get("PANEL_SELF_UPDATE") == "1" and _su_env.get("PANEL_BRANCH") == "evil",
      repr({k: v for k, v in _su_env.items() if k.startswith("PANEL_")}))
check("helper self-update: ...even when the environment it inherited says otherwise",
      (_su_env_blank or {}).get("PANEL_SELF_UPDATE") == "1")
_su_probe = _rs_sub.run(
    ["bash", "-c", "set -euo pipefail\nPANEL_USER=''\n" + _inst_shfn("_panel_started_run")
     + "_panel_started_run && echo PANEL-STARTED || echo OPERATOR\n"],
    capture_output=True, text=True,
    env={k: v for k, v in _su_env.items() if k not in ("SUDO_UID", "SUDO_USER")})
check("helper self-update: ...and install.sh reads that environment as a run the panel started",
      "PANEL-STARTED" in _su_probe.stdout, _su_probe.stdout + _su_probe.stderr)
import ast as _su_ast
# _self_update_run: the self-update's body, which the detached path and the transient unit's job
# both run (_self_update_detached is now only the detach in front of it).
_su_fn2 = next(n for n in _su_ast.walk(_su_ast.parse(open(_helper_path, encoding="utf-8").read()))
               if isinstance(n, _su_ast.FunctionDef) and n.name == "_self_update_run")
check("helper self-update: the detached run takes its environment from _self_update_env",
      any(isinstance(n, _su_ast.Call) and isinstance(n.func, _su_ast.Name)
          and n.func.id == "_self_update_env" for n in _su_ast.walk(_su_fn2))
      and not any(isinstance(n, _su_ast.Subscript) and isinstance(n.value, _su_ast.Name)
                  and n.value.id == "env" for n in _su_ast.walk(_su_fn2)))
for _src in ("HELPER_SRC", "DBM_SRC"):
    check("install.sh: no longer installs root-owned files straight from %s" % _src,
          _src not in _inst)

# The narrow grant must not quietly re-admit any of the things that were call sites. Each of these
# runs whatever argv you hand it, so permitting one is permitting everything.
# Sliced with find(), not index(): an anchor that has MOVED must fail this gate, not raise out of
# the module and take the other 1900 checks with it. (Injecting a change to the grant condition
# did exactly that — the suite died at import with a ValueError instead of reporting a failure.)
_g_i = _inst.find('if { [[ "${HELPER_OK}"')
_g_j = _inst.find("chmod 440 /etc/sudoers.d")
check("install.sh: the sudoers grant block is where this gate expects it",
      _g_i != -1 and _g_j > _g_i, "start=%d end=%d" % (_g_i, _g_j))
# Scanned as the LINES THAT ARE WRITTEN, not as the whole block. The block's comments explain what
# the grant deliberately excludes, and naming `sudo -u` or `/bin/bash` in prose must not read as
# granting them — but the substring scan said it did. Extracting the echoed lines is also the
# stricter reading: with it, a widening cannot hide inside a comment either.
_g_else = _inst.find("\n    else\n", _g_i)
_narrow_branch = _inst[_g_i:_g_else] if (_g_i != -1 and _g_else > _g_i) else ""
_grant_lines = re.findall(r'echo "(\$\{PANEL_USER\}[^"]*)"', _narrow_branch)
check("install.sh: the gate found the narrow grant's own lines",
      len(_grant_lines) == 2, "found %r" % (_grant_lines,))
for _never in ("systemd-run", "/bin/bash", "/bin/sh", "tailscale", "sudo -u"):
    check("install.sh: the narrow grant does not permit %s" % _never,
          bool(_grant_lines) and not any(_never in _l for _l in _grant_lines),
          "grant=%r" % (_grant_lines,))
# ...and the Runas targets are exactly root (reachable only by running the helper) and the game
# group. An `ALL=(ALL)` here would be the wide grant wearing the narrow branch's name, and a named
# user would be a target whose membership nothing controls.
check("install.sh: the narrow grant's Runas targets are root-via-helper and the game group",
      sorted(re.findall(r"ALL=\((.*?)\)", " ".join(_grant_lines))) == ["%${GAME_GROUP}", "root"],
      "grant=%r" % (_grant_lines,))
check("install.sh: ...and root's line permits ONLY the helper, nothing else",
      any(_l.endswith("NOPASSWD: ${HELPER_DST}") for _l in _grant_lines if "(root)" in _l),
      "grant=%r" % (_grant_lines,))

# ── The update's snapshot and its rollback, RUN rather than read ──────────────────────────────
# The snapshot is the only thing standing between a failed update and a dead install, and its
# check was `[ -s ... ]` — non-empty. The failure the comment beside it names by name is the disk
# filling mid-write, which produces a TRUNCATED archive: non-empty, so it passed. The rollback
# then wiped PANEL_DIR of everything but data/ and venv/ and fed that stream to `tar -xzf` as the
# ONE bare command in the whole failure path — so `set -e` killed the script right there, past
# install_deps, past the service restart and past BOTH die messages, leaving a half-populated
# install and no explanation. The in-panel self-update only watches the log, so nobody is told.
#
# Both halves are EXTRACTED FROM install.sh and executed here. A reimplementation of them would
# pass whatever install.sh actually says.
import subprocess as _sh_sub
from shlex import quote as _shlex_q
_inst_txt = open(os.path.join(_root, "install.sh"), encoding="utf-8").read()
_snap_fn = [ln for ln in _inst_txt.splitlines() if ln.strip().startswith("snapshot_ok() {")]
check("install.sh: the snapshot check is a named function this test can run",
      len(_snap_fn) == 1, str(_snap_fn))
_rb_start = '    if ! ${TREE_SUDO:-} tar -C "${PANEL_DIR}" -xzf "${BACKUP}/code.tgz"; then'
check("install.sh: the rollback's unpack is guarded, not bare",
      _rb_start in _inst_txt and 'tar -C "${PANEL_DIR}" -xzf "${BACKUP}/code.tgz"\n' not in _inst_txt)
if _snap_fn and _rb_start in _inst_txt:
    _rb_i = _inst_txt.index(_rb_start)
    _rb_block = _inst_txt[_rb_i:_inst_txt.index("\n    fi\n", _rb_i) + len("\n    fi\n")]

    def _run_snip(body, panel_dir, backup):
        script = ("set -euo pipefail\n"
                  'die() { echo "DIE: $*"; exit 1; }\n'
                  'PANEL_DIR=%s\nBACKUP=%s\n' % (_shlex_q(panel_dir), _shlex_q(backup))
                  + body + "\necho REACHED_END\n")
        return _sh_sub.run(["bash", "-c", script], capture_output=True, text=True)

    _sb = _tempfile.mkdtemp(prefix="inst-rollback-")
    _pd, _bk_dir = os.path.join(_sb, "panel"), os.path.join(_sb, "backup")
    os.makedirs(os.path.join(_pd, "data"))
    os.makedirs(os.path.join(_pd, "venv"))
    os.makedirs(_bk_dir)
    for _f in ("app.py", "manage.py"):
        with open(os.path.join(_pd, _f), "w", encoding="utf-8") as _fh:
            _fh.write("# %s\n" % _f)
    _sh_sub.run(["tar", "-C", _pd, "--exclude=./venv", "--exclude=./data", "-czf",
                 os.path.join(_bk_dir, "good.tgz"), "."], check=True)
    _good = open(os.path.join(_bk_dir, "good.tgz"), "rb").read()
    # A snapshot truncated by a disk filling mid-write: non-empty, unreadable.
    with open(os.path.join(_bk_dir, "code.tgz"), "wb") as _fh:
        _fh.write(_good[:max(64, len(_good) // 3)])
    _snap_body = _snap_fn[0].strip() + '\nsnapshot_ok "${BACKUP}/code.tgz" || die "empty or unreadable"'
    _r = _run_snip(_snap_body, _pd, _bk_dir)
    check("install.sh: a TRUNCATED snapshot is refused (it is non-empty, which -s called fine)",
          _r.returncode == 1 and "DIE:" in _r.stdout and "REACHED_END" not in _r.stdout,
          "%s %r" % (_r.returncode, _r.stdout))
    _r = _run_snip(_snap_fn[0].strip() + '\nsnapshot_ok "${BACKUP}/good.tgz" || die "no"', _pd, _bk_dir)
    check("install.sh: ...and a good one still passes",
          _r.returncode == 0 and "REACHED_END" in _r.stdout, "%s %r" % (_r.returncode, _r.stdout))
    # The rollback itself, against that truncated snapshot: it must DIE with an explanation, not
    # be killed by set -e in the middle.
    _r = _run_snip(_rb_block, _pd, _bk_dir)
    check("install.sh: a rollback that cannot unpack says so instead of dying silently",
          _r.returncode == 1 and "DIE:" in _r.stdout and "INCOMPLETE" in _r.stdout
          and "REACHED_END" not in _r.stdout, "%s %r %r" % (_r.returncode, _r.stdout, _r.stderr))
    check("install.sh: ...and the message names the snapshot the operator has to restore by hand",
          "code.tgz" in _r.stdout, repr(_r.stdout))
    # Control: a good snapshot rolls back and carries on to the rest of the failure path.
    _sh_sub.run(["cp", os.path.join(_bk_dir, "good.tgz"), os.path.join(_bk_dir, "code.tgz")],
                check=True)
    os.remove(os.path.join(_pd, "app.py"))
    _r = _run_snip(_rb_block, _pd, _bk_dir)
    check("install.sh: a good snapshot rolls back and execution continues past it",
          _r.returncode == 0 and "REACHED_END" in _r.stdout
          and os.path.exists(os.path.join(_pd, "app.py")), "%s %r" % (_r.returncode, _r.stdout))
    _shutil.rmtree(_sb, ignore_errors=True)

# ROOT_TOOLS_OK is what write_sudoers_grant reads, and its own comment says it means "every
# root-owned piece is in place … the helper, db_maintenance, and the root-owned installer". It was
# set on the db_maintenance install alone: the panel.conf write was an unchecked && chain whose
# status was discarded, and the installer copy carried `|| true`. A narrow grant could be written
# on a host missing either.
_rt_lines = _inst_txt.splitlines()
_rt_set = [i for i, ln in enumerate(_rt_lines) if ln.strip() == "ROOT_TOOLS_OK=1"]
check("install.sh: ROOT_TOOLS_OK is set in exactly one place", len(_rt_set) == 1, str(_rt_set))
if len(_rt_set) == 1:
    _rt_guard = _rt_lines[_rt_set[0] - 1].strip()
    check("install.sh: ...and only once panel.conf AND the root-owned installer both landed",
          _rt_guard == 'if [[ "${CONF_OK}" -eq 1 ]] && [[ "${INST_OK}" -eq 1 ]]; then', _rt_guard)
    check("install.sh: the installer copy records its own success rather than `|| true`",
          '"${_istage}" "${INSTALLER_DST}" 2>/dev/null && INST_OK=1' in _inst_txt)

# ── panel-self-update: root opens its log inside the panel's own data dir ──────────────────────
# _self_update_detached ran `open(os.path.join(data_dir, "self-update.log"), "w")` AS ROOT. data/
# belongs to the panel user, so a symlink at that name made root truncate — or create — any file
# on the box with one panel-self-update call. _open_log_in_dir pins the directory, unlinks the
# name and CREATES the log O_EXCL; a symlink and a hard link planted there must both survive
# untouched. Driven for real in a temp dir; the caller is then held to it by AST.
import ast as _sul_ast
_sul_tmp = _tempfile.mkdtemp(prefix="selfupdate-log-")
_sul_victim = os.path.join(_sul_tmp, "root-owned-file")
_sul_data = os.path.join(_sul_tmp, "data")
os.makedirs(_sul_data)
with open(_sul_victim, "w", encoding="utf-8") as _fh:
    _fh.write("ORIGINAL")
_sul_log = os.path.join(_sul_data, _helper.SELF_UPDATE_LOG)
os.symlink(_sul_victim, _sul_log)
with _helper._open_log_in_dir(_sul_data, _helper.SELF_UPDATE_LOG) as _fh:
    _fh.write("=== panel self-update ===\n")
check("helper self-update: a symlink at the log name is not written through",
      open(_sul_victim, encoding="utf-8").read() == "ORIGINAL",
      repr(open(_sul_victim, encoding="utf-8").read()))
check("helper self-update: ...and the log is a real file holding what was written (positive control)",
      not os.path.islink(_sul_log)
      and open(_sul_log, encoding="utf-8").read() == "=== panel self-update ===\n")
os.unlink(_sul_log)
os.link(_sul_victim, _sul_log)
# The fchown is observed through a stand-in (review 1124): the same uid makes the directory and the log
# here (the test user, or root on CI), so the owner test alone held with the fchown deleted, and on a
# real root self-update the log would stay root's, which the panel can neither read nor rotate.
_sul_chown, _sul_o_os = [], _helper.os
_sul_o_fchown = _sul_o_os.fchown
try:
    _helper.os = _R20dOver(_sul_o_os, fchown=lambda fd, u, g: (_sul_chown.append((u, g)), _sul_o_fchown(fd, u, g)))
    with _helper._open_log_in_dir(_sul_data, _helper.SELF_UPDATE_LOG) as _fh:
        _fh.write("new run\n")
finally:
    _helper.os = _sul_o_os
check("helper self-update: a HARD link at the log name is not truncated either",
      open(_sul_victim, encoding="utf-8").read() == "ORIGINAL",
      repr(open(_sul_victim, encoding="utf-8").read()))
check("helper self-update: ...the log is a fresh file owned like its directory",
      os.stat(_sul_log).st_nlink == 1 and os.stat(_sul_log).st_uid == os.stat(_sul_data).st_uid
      and _sul_chown == [(os.stat(_sul_data).st_uid, os.stat(_sul_data).st_gid)]
      and open(_sul_log, encoding="utf-8").read() == "new run\n", repr(_sul_chown))
_sul_fn = next(n for n in _sul_ast.walk(_sul_ast.parse(open(_helper_path, encoding="utf-8").read()))
               if isinstance(n, _sul_ast.FunctionDef) and n.name == "_self_update_run")
_sul_calls = [n.func.id for n in _sul_ast.walk(_sul_fn)
              if isinstance(n, _sul_ast.Call) and isinstance(n.func, _sul_ast.Name)]
check("helper self-update: the detached run opens its log through _open_log_in_dir, never open()",
      "_open_log_in_dir" in _sul_calls and "open" not in _sul_calls, repr(_sul_calls))

# ── panel-self-update: what root executes out of a directory the panel owns ────────────────────
# `panel-self-update` runs the root-owned install.sh as root with cwd=PANEL_DIR, and its docstring
# argues the ROOT-run part is "fixed and small". Three lines said otherwise, and a compromised
# panel reaches all three by writing into its own checkout and calling the verb:
#
#   [2/6]  root ran ${PANEL_DIR}/venv/bin/python3 on ${PANEL_DIR}/db_maintenance.py — a
#          panel-owned interpreter on a panel-owned script, BEFORE any git fetch, so nothing
#          about it is "the new code we verified". Arbitrary root execution, no update involved.
#   deps   root ran the panel-owned venv pip against the panel-owned requirements.txt, and pip
#          executes setup.py and wheel hooks.
#   root   install_root_tools copies ${PANEL_DIR}/tools/panel-helper over the path the sudoers
#   tools  rule names — root replacing the privilege boundary with a file from the checkout.
#          `git reset --hard origin/<branch>` overwrites the checkout first, but `origin` lives in
#          the panel-owned .git/config and _gitc runs git AS THE CHECKOUT OWNER.
#
# All three are EXTRACTED from install.sh and run here, with id/sudo/stat/python3 shimmed so
# nothing escalates: what is asserted is the argv that would have run.
import shlex as _su_shlex
_su_txt = open(os.path.join(_root, "install.sh"), encoding="utf-8").read()


def _su_between(start, end):
    i = _su_txt.index(start)
    j = _su_txt.index(end, i)
    return _su_txt[i:j + len(end)]


def _su_find(start, end):
    # For checks written against a block a change might remove: an empty body fails them by name,
    # where _su_between's ValueError would take the whole suite down with no tally.
    try:
        return _su_between(start, end)
    except ValueError:
        return ""


def _su_run(body, env_lines, extra=""):
    # install.sh's file-placement helpers: these cuts find the moved root files through panel_file.
    return _sh_sub.run(["bash", "-c", "set -uo pipefail\nwarn() { echo \"WARN $*\"; }\n"
                        + extra + env_lines + _inst_placement() + body], capture_output=True, text=True)


_su_sb = _tempfile.mkdtemp(prefix="selfupdate-")


def _f2b_loop_words(text):
    """Return the words of uninstall.sh's `for _f2b_f in ...; do` list (continuations joined, comments dropped)."""
    at = text.find("for _f2b_f in ")
    if at < 0:
        return []
    lines = text[at + len("for _f2b_f in "):text.find("; do", at)].split("\n")
    # A `#` that starts a word comments out the rest of its line: a path named only there is not removed.
    return [w for ln in lines for w in re.sub(r"(?:^|\s)#.*$", " ", ln.rstrip("\\")).split()]


def _f2b_lines_outside_loop(text):
    """The code lines of a script that name /etc/fail2ban outside the removal loop's own lines.

    Comment lines aside; the reload is no path. A whole-file "is the kept file named anywhere"
    test let `rm -f /etc/fail2ban/jail.d/zz-panel-*.local` (or `rm -rf /etc/fail2ban/jail.d`)
    outside the loop delete the kept SSH-port jail with the check green. _web_parts() only prints what is
    left behind, so it is read as no removal while it has no command that could be one.
    """
    listing = re.search(r"^_web_parts\(\) \{.*?^\}$", text, re.S | re.M)
    if listing and not re.search(r"\b(rm|unlink|mv|find|truncate)\b", listing.group(0)):
        text = text.replace(listing.group(0), "", 1)
    at = text.find("for _f2b_f in ")
    loop = text[at:text.find("; do", at) + 4] if at >= 0 else ""
    return [ln.strip() for ln in text.replace(loop, "", 1).splitlines()
            if "/etc/fail2ban" in ln and not ln.lstrip().startswith("#")]


try:
    os.makedirs(os.path.join(_su_sb, "panel", "venv", "bin"))
    open(os.path.join(_su_sb, "panel", "venv", "bin", "python3"), "w").close()
    import stat as _su_stat
    os.chmod(os.path.join(_su_sb, "panel", "venv", "bin", "python3"),
             _su_stat.S_IRWXU)
    open(os.path.join(_su_sb, "panel", "db_maintenance.py"), "w").close()
    os.makedirs(os.path.join(_su_sb, "rootlib"))
    open(os.path.join(_su_sb, "rootlib", "db_maintenance.py"), "w").close()
    _su_env = "PANEL_DIR=%s\n" % _su_shlex.quote(os.path.join(_su_sb, "panel"))

    _su_dbm = _su_between('    DBM_RUN=""', '    fi\n    if [[ -n "${DBM_RUN}" ]]; then')
    _su_dbm = _su_dbm.rsplit("    if [[ -n", 1)[0] + '\necho "DBM_RUN=${DBM_RUN}"\n'
    _su_real = _su_dbm.replace("/usr/local/lib/linuxgsm-panel/db_maintenance.py",
                               os.path.join(_su_sb, "rootlib", "db_maintenance.py"))
    _su_gone = _su_dbm.replace("/usr/local/lib/linuxgsm-panel/db_maintenance.py",
                               os.path.join(_su_sb, "nope.py"))
    _r = _su_run(_su_real, _su_env, extra="id() { echo 0; }\n").stdout.strip()
    check("install.sh: as ROOT, db maintenance is the root-owned script under the system python",
          _r == "DBM_RUN=python3 %s" % os.path.join(_su_sb, "rootlib", "db_maintenance.py"), _r)
    _r = _su_run(_su_gone, _su_env, extra="id() { echo 0; }\n").stdout.strip()
    check("install.sh: ...and with no root-owned copy it runs NOTHING, rather than the checkout's",
          _r == "DBM_RUN=", _r)
    _r = _su_run(_su_real, _su_env, extra="id() { echo 1000; }\n").stdout.strip()
    check("install.sh: an unprivileged install still uses its own venv (no boundary to cross)",
          _r.endswith("/panel/venv/bin/python3 %s/panel/db_maintenance.py" % _su_sb), _r)

    # pip: as the OWNER, and as root only over a tree of root's that nobody else can swap: a
    # root-owned folder in the panel user's home could be renamed away after it was looked at.
    _su_deps = (_su_between("_r42i_tree_owner() {", "\n}\n") + _su_between("install_deps() {", "\n}\n")
                + "\ninstall_deps\n")
    _su_me = _sh_sub.run(["id", "-un"], capture_output=True, text=True).stdout.strip()
    _su_shim = ("id() { echo 0; }\n"
                "stat() { echo 41ed 2 %s; }\n"   # a directory, and its owner
                "sudo() { echo \"SUDO $*\"; }\n"
                "python3() { echo \"python3 $*\"; }\n")
    _r = _su_run(_su_deps, _su_env + "PANEL_USER=%s\n" % _su_shlex.quote(_su_me),
                 extra=_su_shim % _su_shlex.quote(_su_me)).stdout
    check("install.sh: on the update path pip runs as the checkout's owner, not as root",
          _r.count("SUDO -u %s" % _su_me) >= 2, repr(_r[:200]))
    _r = _su_run(_su_deps, _su_env + "PANEL_USER=%s\n" % _su_shlex.quote(_su_me),
                 extra="_panel_dir_fixed() { return 1; }\n" + _su_shim % "root").stdout
    check("install.sh: ...and as the panel's account over a root-owned tree in that account's home",
          _r.count("SUDO -u %s" % _su_me) >= 2, repr(_r[:200]))
    _r = _su_run(_su_deps, _su_env + "PANEL_USER=%s\n" % _su_shlex.quote(_su_me),
                 extra="_panel_dir_fixed() { return 0; }\n" + _su_shim % "root").stdout
    check("install.sh: ...while a root-owned tree where only root can put one is still root's to install in",
          "SUDO" not in _r and "python3 -I -m venv" in _r, repr(_r[:200]))

    # pip itself comes from its hash-locked lockfile, requirements-bootstrap.txt. It was
    # `pip install --upgrade pip`: whatever PyPI served, unhashed, the first thing the venv ran.
    # With the file: installed hash-checked and wheels-only, as the owner, BEFORE requirements.txt
    # (so the requirements go in through the pinned pip). Without it — an update pinned to an older
    # commit, or a rollback to one — the venv's own pip is kept: nothing unpinned in its place.
    _su_pd = os.path.join(_su_sb, "panel")
    _su_boot = os.path.join(_su_pd, "requirements-bootstrap.txt")
    _su_pip = "SUDO -u %s %s/venv/bin/pip install --quiet " % (_su_me, _su_pd)
    _su_info = "info() { echo \"INFO $*\"; }\n"
    with open(_su_boot, "w") as _fh:
        _fh.write("pip==26.2.1 --hash=sha256:%s\n" % ("0" * 64))
    try:
        _r = _su_run(_su_deps, _su_env + "PANEL_USER=%s\n" % _su_shlex.quote(_su_me),
                     extra=_su_info + _su_shim % _su_shlex.quote(_su_me)).stdout
    finally:
        os.remove(_su_boot)
    _su_lines = _r.splitlines()
    _su_bline = _su_pip + "--require-hashes --only-binary :all: -r %s" % _su_boot
    _su_rline = _su_pip + "-r %s/requirements.txt" % _su_pd
    check("install.sh: pip comes from requirements-bootstrap.txt, hash-checked and wheels-only, "
          "as the owner, before requirements.txt",
          _su_bline in _su_lines and _su_rline in _su_lines
          and _su_lines.index(_su_bline) < _su_lines.index(_su_rline)
          and "--upgrade" not in _r, repr(_r[:600]))
    _r = _su_run(_su_deps, _su_env + "PANEL_USER=%s\n" % _su_shlex.quote(_su_me),
                 extra=_su_info + _su_shim % _su_shlex.quote(_su_me)).stdout
    check("install.sh: ...and a version without that file keeps the venv's pip, upgrading nothing "
          "unpinned, and still installs requirements.txt",
          _su_rline in _r.splitlines() and "--upgrade" not in _r
          and not any("requirements-bootstrap" in _l for _l in _r.splitlines()
                      if not _l.startswith("INFO "))
          and "keeping the venv's own pip" in _r, repr(_r[:600]))

    # Whether an update reinstalls: requirements.txt AND pip's lockfile, so a bump of pip alone
    # reaches the hosts. Run under the script's own `set -euo pipefail` (a failed pipe in the
    # assignment would end the update), against real files.
    _su_dd = _su_find("_deps_digest() {", "\n}\n")

    def _su_digest(files):
        _d = _tempfile.mkdtemp(dir=_su_sb, prefix="digest-")
        for _n, _c in files.items():
            with open(os.path.join(_d, _n), "w") as _fh:
                _fh.write(_c)
        return _sh_sub.run(["bash", "-c", "set -euo pipefail\nPANEL_DIR=%s\n%s\n"
                            "d=\"$(_deps_digest)\"\necho \"DIGEST[${d}]\"\n"
                            % (_su_shlex.quote(_d), _inst_placement() + _su_dd)],
                           capture_output=True, text=True).stdout

    _su_d_req = _su_digest({"requirements.txt": "flask==1\n"})
    _su_d_both = _su_digest({"requirements.txt": "flask==1\n",
                             "requirements-bootstrap.txt": "pip==1\n"})
    _su_d_bump = _su_digest({"requirements.txt": "flask==1\n",
                             "requirements-bootstrap.txt": "pip==2\n"})
    _su_d_none = _su_digest({"requirements-bootstrap.txt": "pip==2\n"})
    check("install.sh: a bump of pip's lockfile alone changes what decides whether an update "
          "reinstalls; no requirements.txt reads as nothing (so it installs), and none of it is "
          "fatal under set -e",
          all(_x.startswith("DIGEST[") for _x in (_su_d_req, _su_d_both, _su_d_bump, _su_d_none))
          and len({_su_d_req, _su_d_both, _su_d_bump}) == 3
          and _su_d_req != "DIGEST[]\n" and _su_d_none == "DIGEST[]\n",
          repr((_su_d_req, _su_d_both, _su_d_bump, _su_d_none)))
    _su_upd = _su_find('    info "[3/6] Fetching the new version…"\n', "\n    ok \"Code updated")
    check("install.sh: ...and the update reads both sides of the fetch through it",
          _su_upd.count('"$(_deps_digest)"') == 2 and "REQ_BEFORE=\"$(_deps_digest)\"" in _su_upd
          and "REQ_AFTER=\"$(_deps_digest)\"" in _su_upd, repr(_su_upd[:300]))

    # An in-place OS release upgrade (22.04 -> 24.04) moves /usr/bin/python3 to a new minor version.
    # The venv's python3 is a symlink to it, so it starts the new interpreter with none of the
    # packages, and the service dies on `import eventlet`. The update path skipped pip whenever
    # requirements.txt was unchanged and venv/bin/python3 existed, and an up-to-date checkout never
    # reached pip at all, so re-running install.sh never repaired it. Stale = what pyvenv.cfg
    # records differs from where the venv's OWN python3 resolves; both read, never run.
    _su_vfns = (_su_find("_venv_python() {", "\n}\n") + "\n"
                + _su_find("_venv_link_python() {", "\n}\n") + "\n"
                + _su_find("_venv_stale() {", "\n}\n") + "\n")
    _su_cfg = os.path.join(_su_sb, "panel", "venv", "pyvenv.cfg")
    _su_vpy = os.path.join(_su_sb, "panel", "venv", "bin", "python3")
    os.makedirs(os.path.join(_su_sb, "sysbin"), exist_ok=True)
    for _v in ("3.10", "3.11", "3.12"):
        _p = os.path.join(_su_sb, "sysbin", "python" + _v)
        open(_p, "w").close()
        os.chmod(_p, _su_stat.S_IRWXU)
    os.remove(_su_vpy)

    def _su_venv(cfg_text, link_to):
        # link_to: "3.12" -> venv/bin/python3 resolves to .../python3.12; "gone" -> dangling.
        if os.path.lexists(_su_vpy):
            os.remove(_su_vpy)
        os.symlink(os.path.join(_su_sb, "sysbin", "python" + ("3.9" if link_to == "gone"
                                                               else link_to)), _su_vpy)
        if cfg_text is None:
            if os.path.exists(_su_cfg):
                os.remove(_su_cfg)
        else:
            with open(_su_cfg, "w") as _fh:
                _fh.write(cfg_text)

    def _su_with_cfg(cfg_text, link_to, body, py_mm="3.12", extra=""):
        _su_venv(cfg_text, link_to)
        return _su_run(_su_vfns + body, _su_env + "PANEL_USER=%s\nPY_MM=%s\n"
                       % (_su_shlex.quote(_su_me), py_mm), extra=extra).stdout

    _su_cfg310 = "home = /usr/bin\ninclude-system-site-packages = false\nversion = 3.10.12\n"
    _su_cfg311 = "home = /opt/pyenv/bin\ninclude-system-site-packages = false\nversion = 3.11.9\n"
    _su_cfg312 = ("home = /usr/bin\ninclude-system-site-packages = false\nversion = 3.12.3\n"
                  "executable = /usr/bin/python3.12\n")
    _su_dshim = _su_shim % _su_shlex.quote(_su_me)
    _r = _su_with_cfg(_su_cfg310, "3.12", _su_deps, extra=_su_dshim)
    check("install.sh: a venv whose python3 now runs another Python is rebuilt clean, as its owner",
          "SUDO -u %s python3 -I -m venv --clear " % _su_me in _r
          and "WARN The venv was built for Python 3.10, and its python3 is now 3.12" in _r,
          repr(_r[:300]))
    _r = _su_with_cfg(_su_cfg312, "3.12", _su_deps, extra=_su_dshim)
    check("install.sh: ...a venv built by the Python it runs is kept (a failed pip must not empty it)",
          "-m venv " in _r and "--clear" not in _r and "WARN" not in _r, repr(_r[:300]))
    # The audit's case: a per-user venv built from pyenv (3.11) while sudo/deploy's PATH finds
    # /usr/bin/python3 (3.10). Comparing with PATH rebuilt a working venv on every update.
    _r = _su_with_cfg(_su_cfg311, "3.11", _su_deps, py_mm="3.10", extra=_su_dshim)
    check("install.sh: ...and a pyenv venv is not stale just because PATH's python3 differs",
          "--clear" not in _r and "WARN" not in _r, repr(_r[:300]))
    _r = _su_with_cfg(None, "3.12", _su_deps, extra=_su_dshim)
    check("install.sh: ...with no pyvenv.cfg nothing counts as stale",
          "-m venv " in _r and "--clear" not in _r, repr(_r[:300]))
    _r = _su_with_cfg("version_info = 3.10.12\n", "3.12", _su_deps, extra=_su_dshim)
    check("install.sh: ...the version_info spelling (uv's) is read too", "--clear" in _r, repr(_r[:300]))
    _r = _su_with_cfg(_su_cfg310, "gone", _su_deps, extra=_su_dshim)
    check("install.sh: ...and a venv whose interpreter is gone is rebuilt, saying so",
          "--clear" in _r and "WARN The venv was built for Python 3.10, and that interpreter is gone"
          in _r, repr(_r[:300]))
    # install.sh runs under `set -euo pipefail`, which _su_run does not. On a FRESH install there is
    # no venv at all: sed exits 2 (no cfg) and readlink 1 (no venv/bin), and neither may end the
    # install from inside a command substitution.
    _r = _sh_sub.run(["bash", "-c", "set -euo pipefail\nPANEL_DIR=%s\n%s"
                      "a=\"$(_venv_python)\"\nb=\"$(_venv_link_python)\"\n"
                      "if _venv_stale; then s=1; else s=0; fi\necho \"SURVIVED[$a|$b|$s]\"\n"
                      % (_su_shlex.quote(os.path.join(_su_sb, "fresh-panel")), _su_vfns)],
                     capture_output=True, text=True)
    check("install.sh: ...and missing venv files are not fatal under the script's own set -e",
          "SURVIVED[||0]" in _r.stdout, repr(_r))

    _su_skip = _su_find('    info "[4/6] Installing dependencies…"\n',
                        '        ok "Dependencies installed"\n    fi\n').replace("    info ", "    : ", 1)
    _su_skip_env = ("REQ_BEFORE=abc\nREQ_AFTER=abc\n"
                    "install_deps() { echo INSTALL_DEPS; }\nok() { echo \"OK $*\"; }\n")
    _r = _su_with_cfg(_su_cfg310, "3.12", _su_skip_env + _su_skip)
    check("install.sh: an update after an OS release upgrade reinstalls, though requirements match",
          "INSTALL_DEPS" in _r and "skipping pip" not in _r, repr(_r))
    _r = _su_with_cfg(_su_cfg312, "3.12", _su_skip_env + _su_skip)
    check("install.sh: ...and an ordinary code-only update still skips pip",
          "OK Dependencies unchanged" in _r and "INSTALL_DEPS" not in _r, repr(_r))
    # The common case after a release upgrade: no new panel version, so the checkout is current and
    # the "Already up to date" branch used to exit before the only step that rebuilds the venv.
    _su_noop = _su_find('    if [[ -n "${CURRENT_SHA}" ]] && [[ "${CURRENT_SHA}" = "${TARGET_SHA}" ]]',
                        '        exit 0\n    fi\n')
    _su_noop_env = ("CURRENT_SHA=abc\nTARGET_SHA=abc\nFROM_VER=1\nORIGIN_TRUSTED=0\n"
                    "info() { echo \"INFO $*\"; }\nok() { echo \"OK $*\"; }\n"
                    "check_origin_trusted() { :; }\ninstall_root_tools() { :; }\n"
                    "write_sudoers_grant() { :; }\nwrite_terminal_sudo_grant() { :; }\n"
                    "install_recovery_command() { :; }\nensure_tree_modes() { :; }\n"
                    "ensure_service_unit() { UNIT_CHANGED=0; }\n"
                    # the branch's last line is install.sh's own function, run as written
                    + _su_find("update_noop_line() {", "\n}\n") + "\n")
    _r = _su_with_cfg(_su_cfg310, "3.12", _su_noop_env + _su_noop + "echo FULL_UPDATE\n")
    check("install.sh: an up-to-date checkout with a stale venv takes the full update, saying why",
          "FULL_UPDATE" in _r and "Already up to date" not in _r
          and "the venv was built for Python 3.10, and its python3 is now 3.12" in _r, repr(_r))
    _r = _su_with_cfg(_su_cfg312, "3.12", _su_noop_env + _su_noop + "echo FULL_UPDATE\n")
    check("install.sh: ...and with a current venv it is still 'Already up to date'",
          "OK Already up to date" in _r and "FULL_UPDATE" not in _r, repr(_r))
    # ...and a HOLD, which takes this same branch (HEAD is the target), ends it with 'Not updated'
    # and the reason _choose_update_target gave: the branch's own last line, run as written.
    _r = _su_with_cfg(_su_cfg312, "3.12", _su_noop_env + "UPD_WHY=hold\nUPD_HOLD_WHY='the pin was "
                      "sideways'\nDEFAULT_BRANCH=main\n" + _su_noop + "echo FULL_UPDATE\n")
    check("install.sh: ...while a HOLD through that branch ends 'Not updated: held at', with the reason",
          _r.rstrip().endswith("WARN Not updated: held at abc, because the pin was sideways. The panel "
                               "was left running.") and "Already up to date" not in _r
          and "FULL_UPDATE" not in _r, repr(_r))

    # recover.sh runs manage.py with the same venv: say what happened instead of a traceback, and
    # only when it is true (its remedy, re-running install.sh, now works on a current checkout).
    _su_rec_all = open(os.path.join(_root, "panel", "install", "recover.sh"), encoding="utf-8").read()
    _su_rec = _su_rec_all[_su_rec_all.index('VENV_PY="$('):
                          _su_rec_all.index('if [[ -n "${STALE_WHY}" ]]; then')] if (
        'VENV_PY="$(' in _su_rec_all and 'if [[ -n "${STALE_WHY}" ]]; then' in _su_rec_all) else ""
    _su_rec_end = _su_rec_all.find("\nfi\n", _su_rec_all.find('if [[ -n "${STALE_WHY}" ]]; then'))
    _su_rec += _su_rec_all[_su_rec_all.find('if [[ -n "${STALE_WHY}" ]]; then'):_su_rec_end + 4] if (
        _su_rec and _su_rec_end > 0) else ""

    def _su_rec_run(cfg_text, link_to):
        _su_venv(cfg_text, link_to)
        return _sh_sub.run(["bash", "-c", "set -euo pipefail\nPANEL_DIR=%s\n%s\necho REACHED"
                            % (_su_shlex.quote(os.path.join(_su_sb, "panel")), _su_rec)],
                           capture_output=True, text=True)

    _r = _su_rec_run(_su_cfg310, "3.12")
    check("recover.sh: a venv from before an OS release upgrade is named, not run",
          _r.returncode == 1 and "REACHED" not in _r.stdout
          and "built for Python 3.10, and its python3 is now 3.12" in _r.stderr, repr(_r))
    _r = _su_rec_run(_su_cfg310, "gone")
    check("recover.sh: ...a vanished interpreter is called gone, not 'now 3.10'",
          _r.returncode == 1 and "and that interpreter is gone" in _r.stderr, repr(_r))
    _r = _su_rec_run(_su_cfg311, "3.11")
    check("recover.sh: ...a working pyenv venv goes on to run", "REACHED" in _r.stdout, repr(_r))
    _r = _su_rec_run(_su_cfg312, "3.12")
    check("recover.sh: ...and so does a current one", "REACHED" in _r.stdout, repr(_r))
    # Put the sandbox back the way the checks above found it.
    _su_venv(None, "3.12")
    os.remove(_su_vpy)
    open(_su_vpy, "w").close()
    os.chmod(_su_vpy, _su_stat.S_IRWXU)

    # Prerequisites. One `sudo apt-get install` of the set, its non-interactive settings through
    # `env` (a sudo allowing only apt-get falls back to plain apt-get: part107). tzdata is a step of
    # its own: only when the zone database
    # is missing (minimal images; zoneinfo then rejects every time zone name), noninteractive (it
    # otherwise stops the install to ask for a region), and --no-upgrade.
    _su_pre = _su_find("# If anything's missing, install it automatically", "\nfi\n")
    _su_tz = _su_find('TZ_DB="/usr/share/zoneinfo/UTC"', "\nfi\n")
    _su_pre_shim = ("info() { :; }\nid() { echo 1000; }\nsudo() { echo \"SUDO $*\"; }\n"
                    "command() { [ \"$2\" = apt-get ] || [ \"$2\" = git ] || [ \"$2\" = curl ]; }\n")
    _r = _su_run(_su_pre, "", extra=_su_pre_shim + "_venv_works() { return 1; }\n").stdout
    check("install.sh: missing prerequisites are still one `sudo apt-get install`, non-interactive",
          "SUDO env DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a apt-get install -y python3-venv "
          "python3-pip git curl wget cron ufw openssh-client\n" in _r
          and _r.count("apt-get install") == 1 and "tzdata" not in _r, repr(_r))
    # wget, cron and ufw are what the panel itself runs on its host, and Ubuntu's minimal images
    # lack them: any ONE missing (the venv, git and curl all present) installs the set; a host that
    # has every one of them runs no apt at all.
    for _su_tool in ("wget", "crontab", "ufw", "ssh-keygen"):
        _r = _su_run(_su_pre, "", extra=_su_pre_shim.replace(
            "command() { ", "command() { [ \"$2\" != %s ]; return; " % _su_tool)
            + "_venv_works() { return 0; }\n").stdout
        check("install.sh: a host missing only %s gets the prerequisites installed" % _su_tool,
              " apt-get install -y python3-venv python3-pip git curl wget cron ufw openssh-client\n" in _r,
              repr(_r))
    _r = _su_run(_su_pre, "", extra=_su_pre_shim.replace("command() { ", "command() { return 0; ")
                 + "_venv_works() { return 0; }\n").stdout
    check("install.sh: ...and a host with every prerequisite runs no apt for them", "SUDO" not in _r,
          repr(_r))
    _r = _su_run(_su_tz.replace("/usr/share/zoneinfo/UTC", os.path.join(_su_sb, "no-zoneinfo")),
                 "", extra=_su_pre_shim).stdout
    check("install.sh: a host with no zone database gets tzdata alone, noninteractive, no upgrades",
          "SUDO env DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1 apt-get install -y"
          " --no-upgrade tzdata" in _r, repr(_r))
    _r = _su_run(_su_tz.replace("/usr/share/zoneinfo/UTC", _su_vpy), "", extra=_su_pre_shim).stdout
    check("install.sh: ...and a host that has one runs no apt for it", "SUDO" not in _r, repr(_r))

    # gamedig is installed with npm. NodeSource's nodejs bundles npm; the distro's does not, and
    # Ubuntu 24.04 and 26.04 ship a Node new enough to take the distro path — so every install
    # there ended with node, no npm, and no gamedig, silently. Driven with shims: node answers v22,
    # and npm/gamedig exist only once something installed them. ensure_nodejs stops at npm now:
    # gamedig is install_gamedig's (driven below), from the pinned lockfile, never `npm install`.
    _eg = _su_find("ensure_nodejs() {", "\n}\n")
    # Every apt-get in it goes through _r30a_apt_ni, defined at the top of install.sh.
    _eg_apt = _su_find("APT_NI_ENV=(", "\n}\n")
    _eg_shim = ('info() { echo "INFO $*"; }\nok() { echo "OK $*"; }\nwarn() { echo "WARN $*"; }\n'
                'id() { echo 0; }\nnode() { echo v22.3.0; }\ntee() { cat >/dev/null; }\n'
                'chmod() { :; }\napt-cache() { :; }\n'
                'command() { case "$2" in\n'
                '  apt-get|jq|curl|pigz|node) return 0 ;;\n'
                '  npm) [ -f "$SB/npm" ] ;;\n  gamedig) [ -f "$SB/gamedig" ] ;;\n'
                '  *) return 1 ;; esac; }\n'
                # install.sh sends these to /dev/null, so they record to a file of their own.
                'apt-get() { echo "APT $*" >> "$SB/calls"; [ "$*" = "install -y npm" ]'
                ' && touch "$SB/npm"; return 0; }\n'
                'npm() { echo "NPM $*" >> "$SB/calls"; touch "$SB/gamedig"; }\n')

    def _eg_run(have_npm, shim=_eg_shim):
        _sb = _tempfile.mkdtemp(prefix="gamedig-", dir=_su_sb)
        if have_npm:
            open(os.path.join(_sb, "npm"), "w").close()
        _out = _su_run(_eg_apt + _eg + "\nensure_nodejs\n", "SB=%s\nNODESOURCE_NODE_MAJOR=22\n"
                       % _su_shlex.quote(_sb), extra=shim).stdout
        _calls = os.path.join(_sb, "calls")
        return _out + (open(_calls, encoding="utf-8").read() if os.path.exists(_calls) else "")
    _r = _eg_run(False)
    check("install.sh: a distro Node without npm gets npm, and npm installs nothing here",
          bool(_eg) and "APT install -y npm" in _r and "NPM " not in _r, repr(_r[-300:]))
    _r = _eg_run(True)
    check("install.sh: ...and a host that has npm does not reinstall it",
          "APT install -y npm" not in _r and "NPM " not in _r, repr(_r[-300:]))
    # The version tests are [[ -lt ]] / [[ -ge ]], which read their operands as ARITHMETIC: a
    # leading zero is octal there ("08" an error, "020" is 16), where `[` read decimal. The digits
    # come from `node -v` and `apt-cache policy`, so ensure_nodejs reads each one base 10 first.
    # Driven with the two outputs a bare [[ ]] would get wrong.
    _eg_ns = 'nodesource_setup() { echo "NODESOURCE_SETUP"; return 1; }\n'
    _r = _eg_run(True, _eg_shim.replace("node() { echo v22.3.0; }", "node() { echo v08.17.0; }")
                 + _eg_ns)
    check("install.sh: ensure_nodejs reads `node -v` v08 as Node 8 (too old, so it installs one), "
          "not as an octal error",
          "v22.3.0" in _eg_shim and "INFO Installing Node.js 22 from NodeSource" in _r
          and "NODESOURCE_SETUP" in _r, repr(_r[-300:]))
    _r = _eg_run(True, _eg_shim.replace("node() { echo v22.3.0; }", "node() { echo v12.22.9; }")
                 .replace("apt-cache() { :; }",
                          "apt-cache() { printf '  Installed: (none)\\n  Candidate: 020.1.0\\n'; }")
                 + _eg_ns)
    check("install.sh: ...and reads the distro's candidate 020 as Node 20 (new enough), not octal 16",
          "apt-cache() { :; }" in _eg_shim and "INFO Installing Node.js 20 from the distro" in _r
          and "APT install -y nodejs" in _r, repr(_r[-300:]))

    # ── install_gamedig: the three files root-owned from root's own source, then the script ──────
    # Root runs install-gamedig.sh, so it is a boundary file like the helper: it must come from
    # stage_root_source (root's own clone, or a checkout nobody else can write), never from the
    # panel-owned checkout — and not at all from an untrusted origin. All three or none: a new
    # lockfile beside an old package.json is a tree npm ci refuses, and a new script beside an old
    # lockfile installs the old tree. Driven with stage_root_source and `install` as shims, the
    # "root source" and the checkout holding DIFFERENT bytes so a read from the wrong one shows.
    _ig = _su_find('GAMEDIG_DIR="${HELPER_DIR}/gamedig"', "\n}\n")
    _ig_shim = ('info() { echo "INFO $*"; }\nok() { echo "OK $*"; }\nid() { echo 0; }\n'
                '_prepare_root_source() { :; }\n'
                'stage_root_source() { [ -f "$SB/rootsrc/$1" ] || return 1;'
                ' cp "$SB/rootsrc/$1" "${HELPER_DIR}/.stage-$2" && echo "${HELPER_DIR}/.stage-$2"; }\n'
                'install() { local d=0 m="" a=(); while [ $# -gt 0 ]; do case "$1" in -d) d=1 ;;'
                ' -o|-g) shift ;; -m) shift; m="$1" ;; *) a+=("$1") ;; esac; shift; done;'
                ' if [ "$d" = 1 ]; then mkdir -p "${a[@]}"; return; fi;'
                ' [ "${a[1]##*/}" = ".new-${IG_FAIL:-}" ] && return 1;'
                ' cp "${a[0]}" "${a[1]}" && chmod "$m" "${a[1]}"; }\n')

    def _ig_run(trusted=True, drop=None, script_rc=0, preplaced=False, fail_install=""):
        """(output, {name: (bytes, mode)} placed, leftover stage/temp files) for one install_gamedig.
        fail_install: the file whose root-owned `install` fails (the step after staging)."""
        _sb = _tempfile.mkdtemp(prefix="install-gamedig-sh-", dir=_su_sb)
        for _where, _tag in (("rootsrc", b"ROOTSRC"), (os.path.join("panel"), b"CHECKOUT")):
            _d = os.path.join(_sb, _where, "tools", "gamedig")
            os.makedirs(_d)
            for _n in ("package.json", "package-lock.json"):
                with open(os.path.join(_d, _n), "wb") as _fh:
                    _fh.write(_tag + b" " + _n.encode() + b"\n")
            with open(os.path.join(_d, "install-gamedig.sh"), "wb") as _fh:
                _fh.write(b"#!/bin/sh\n# " + _tag + b"\necho \"install-gamedig: RAN $0 with $(cat "
                          b"\"$(dirname \"$0\")/package-lock.json\")\"\nexit %d\n" % script_rc)
        if drop:
            os.unlink(os.path.join(_sb, "rootsrc", "tools", "gamedig", drop))
        _lib = os.path.join(_sb, "lib")
        if preplaced:
            os.makedirs(os.path.join(_lib, "gamedig"))
            for _n in ("package.json", "package-lock.json", "install-gamedig.sh"):
                with open(os.path.join(_lib, "gamedig", _n), "wb") as _fh:
                    _fh.write(b"OLD\n")
        _env = ("SB=%s\nHELPER_DIR=%s\nPANEL_DIR=%s\nORIGIN_TRUSTED=%d\nIG_FAIL=%s\n"
                % (_su_shlex.quote(_sb), _su_shlex.quote(_lib),
                   _su_shlex.quote(os.path.join(_sb, "panel")), 1 if trusted else 0,
                   _su_shlex.quote(fail_install) if fail_install else "''"))
        _out = _su_run(_ig + '\ninstall_gamedig\necho "RC=$?"\n', _env, extra=_ig_shim).stdout
        _placed = {}
        for _n in ("package.json", "package-lock.json", "install-gamedig.sh"):
            _p = os.path.join(_lib, "gamedig", _n)
            if os.path.exists(_p):
                with open(_p, "rb") as _fh:
                    _placed[_n] = (_fh.read(), os.stat(_p).st_mode & 0o777)
        _left = [_x for _x in (os.listdir(_lib) if os.path.isdir(_lib) else [])
                 if _x.startswith(".stage-")]
        _left += [_x for _x in (os.listdir(os.path.join(_lib, "gamedig"))
                                if os.path.isdir(os.path.join(_lib, "gamedig")) else [])
                  if _x.startswith(".new-")]
        return _out, _placed, _left
    _o, _p, _l = _ig_run()
    check("install.sh: install_gamedig places all three from root's source, 0644/0644/0755",
          bool(_ig) and sorted(_p) == ["install-gamedig.sh", "package-lock.json", "package.json"]
          and all(b"ROOTSRC" in _b and b"CHECKOUT" not in _b for _b, _ in _p.values())
          and _p["package.json"][1] == 0o644 and _p["package-lock.json"][1] == 0o644
          and _p["install-gamedig.sh"][1] == 0o755 and not _l,
          "out=%r placed=%r left=%r" % (_o[-200:], {k: v[1] for k, v in _p.items()}, _l))
    check("install.sh: ...then runs the PLACED script, beside the placed lockfile, and reports it",
          "/lib/gamedig/install-gamedig.sh with ROOTSRC package-lock.json" in _o
          and "OK RAN " in _o and "RC=0" in _o, repr(_o[-300:]))
    _o, _p, _l = _ig_run(trusted=False, preplaced=True)
    check("install.sh: an untrusted origin places nothing, runs nothing, and says so",
          set(_b for _b, _ in _p.values()) == {b"OLD\n"} and "RAN" not in _o
          and "untrusted origin" in _o and "RC=0" in _o, repr(_o[-300:]))
    _o, _p, _l = _ig_run(drop="package-lock.json", preplaced=True)
    check("install.sh: one file that cannot be staged places NONE of them, runs nothing, names it",
          set(_b for _b, _ in _p.values()) == {b"OLD\n"} and "RAN" not in _o
          and "tools/gamedig/package-lock.json" in _o and not _l and "RC=0" in _o,
          "out=%r left=%r" % (_o[-300:], _l))
    # ...and the same when it is the root-owned install of the SECOND file that fails, after the
    # first was already written: nothing lands under its real name until all three are there.
    _o, _p, _l = _ig_run(fail_install="package-lock.json", preplaced=True)
    check("install.sh: ...or whose root-owned install fails part-way: none land, nothing left over",
          set(_b for _b, _ in _p.values()) == {b"OLD\n"} and "RAN" not in _o
          and "tools/gamedig/package-lock.json" in _o and not _l and "RC=0" in _o,
          "out=%r placed=%r left=%r" % (_o[-300:], {k: v[0][:9] for k, v in _p.items()}, _l))
    _o, _p, _l = _ig_run(script_rc=1)
    check("install.sh: a failed gamedig install warns and does not fail the install",
          "WARN gamedig could not be installed" in _o and "RC=0" in _o, repr(_o[-300:]))

    # WHERE it runs. Root runs the staged copy, so it has to follow install_root_tools (and so
    # fetch_code): the update path's gamedig step used to run first thing, on the OLD checkout.
    # Every path that places root-owned pieces places this one too — the full update, the
    # already-up-to-date re-run, and a fresh install.
    import re as _re_ig
    _ig_upd = _su_find('if [[ "${IS_UPDATE}" -eq 1 ]]; then', '\n    BACKUP_ROOT=')
    _ig_full = _su_find("\n    fetch_code\n    _CODE_FETCHED=1", 'ok "Update complete: ')
    _ig_fresh = _su_find("\n_fresh_fetch\n", 'info "[3/4] Registering the service')

    def _ig_after(text, *names):
        """True when each name is called, as a line of its own, after the one before it."""
        _pos = -1
        for _nm in names:
            _m = _re_ig.search(r"^\s*%s(?:\s|$)" % _re_ig.escape(_nm), text[_pos + 1:], _re_ig.M)
            if not _m:
                return False
            _pos += 1 + _m.start()
        return True
    check("install.sh: install_gamedig runs after install_root_tools on every path that places "
          "root-owned pieces",
          _ig_after(_ig_upd, "install_root_tools", "install_gamedig", "exit 0")
          and _ig_after(_ig_full, "install_root_tools", "svc start linuxgsm-panel.service",
                        "if health_check; then", "install_gamedig")
          and _ig_after(_ig_fresh, "ensure_nodejs", "install_root_tools", "install_gamedig"),
          "up-to-date=%r full=%r fresh=%r" % (
              _ig_after(_ig_upd, "install_root_tools", "install_gamedig", "exit 0"),
              _ig_after(_ig_full, "install_root_tools", "svc start linuxgsm-panel.service",
                        "if health_check; then", "install_gamedig"),
              _ig_after(_ig_fresh, "ensure_nodejs", "install_root_tools", "install_gamedig")))

    # ...and on the full update path, only once the health check has PASSED. Between the restart
    # and the health check, an `npm ci` held the verdict and the rollback of a broken release for
    # as long as the registry took.
    _ig_window = _su_find("\n    svc start linuxgsm-panel.service || true   # it was stopped",
                          "\n    if health_check; then\n")
    check("install.sh: the update path installs gamedig after the health check passes, never "
          "between the restart and it",
          bool(_ig_window) and not _re_ig.search(r"^\s*install_gamedig(?:\s|$)", _ig_window, _re_ig.M)
          and _ig_after(_ig_full, "if health_check; then", 'ok "Health check passed',
                        "install_gamedig"),
          "window found=%r" % bool(_ig_window))

    # The add-host bootstrap has the same step for REMOTE hosts: a host that already had a distro
    # Node 18+ skipped straight to the npm install of gamedig. It is hosts._bootstrap_node now —
    # two unprivileged reads and three verbs where it was one root shell piping NodeSource's setup
    # script into bash — driven here with the transport stubbed, one host shape per case.
    from panel.ops.ssh_manager import _core as _nd_core, hosts as _nd_hosts

    def _nd_run(node=("v22.3.0\n", 0), npm=("/usr/bin/npm\n", 0), ns_rc=0, inst_rc=0):
        """(calls, lines): every run_command / run_privileged the step made, and its log lines."""
        _calls = []

        def _rc(server, cmd, **k):
            _calls.append(("cmd", cmd, k.get("sudo")))
            if cmd.startswith("node -v"):
                return ("%s" % node[0], "", node[1])
            if cmd.startswith("command -v npm"):
                return ("%s" % npm[0], "", npm[1])
            return ("", "unexpected command", 1)

        def _rp(server, verb, args=(), **k):
            _calls.append(("verb", verb, list(args or [])))
            if verb == "nodesource-setup":
                return (("NodeSource repository configured (Node.js 24.x, key X)" if ns_rc == 0
                         else "NodeSource's signing key is not the pinned key"), "", ns_rc)
            return ("done", "", inst_rc)
        _saved = (_nd_core.run_command, _nd_core.run_privileged)
        _nd_core.run_command, _nd_core.run_privileged = _rc, _rp
        try:
            _lines = _nd_hosts._bootstrap_node(object())
        finally:
            _nd_core.run_command, _nd_core.run_privileged = _saved
        return _calls, _lines

    def _nd_verbs(calls):
        return [(c[1], c[2]) for c in calls if c[0] == "verb"]
    _c, _l = _nd_run(npm=("", 1))
    check("hosts: a remote with a distro Node 18+ and no npm gets npm before gamedig",
          _nd_verbs(_c) == [("apt-install", ["npm"])], repr(_c))
    _c, _l = _nd_run()
    check("hosts: ...and one that has npm is left alone", _nd_verbs(_c) == [], repr(_c))
    _c, _l = _nd_run(node=("", 127))
    check("hosts: a remote with no Node gets NodeSource (pinned-key verb), then nodejs from it",
          _nd_verbs(_c) == [("nodesource-setup", []), ("apt-install", ["nodejs"])], repr(_c))
    _c, _l = _nd_run(node=("v12.22.9\n", 0))
    check("hosts: ...and so does one whose Node is too old for gamedig (22.04's distro Node 12)",
          _nd_verbs(_c) == [("nodesource-setup", []), ("apt-install", ["nodejs"])], repr(_c))
    _c, _l = _nd_run(node=("", 127), npm=("", 1), ns_rc=1)
    check("hosts: a NodeSource setup that fails installs nothing — not nodejs, and not the distro npm",
          _nd_verbs(_c) == [("nodesource-setup", [])]
          and any("not installed" in _x for _x in _l), repr((_c, _l)))
    _c, _l = _nd_run(node=("", -1))
    check("hosts: a Node check that got no answer is not read as 'no Node' — nothing is installed",
          _nd_verbs(_c) == [] and any("skipped" in _x for _x in _l), repr((_c, _l)))
    _c, _l = _nd_run(npm=("", -1))
    check("hosts: ...nor an npm check that got no answer as 'no npm'",
          _nd_verbs(_c) == [], repr((_c, _l)))
    _c, _l = _nd_run(node=("", 127), npm=("", 1))
    _nd_cmds = [c for c in _c if c[0] == "cmd"]
    check("hosts: the Node step's reads run unprivileged, and no command fetches or pipes a script",
          _nd_cmds and all(c[2] is False for c in _nd_cmds)
          and not any("curl" in c[1] or "setup_lts" in c[1] or "| bash" in c[1] for c in _nd_cmds),
          repr(_nd_cmds))

    # The daily pass (app._node_tools_cron_pass -> ensure_node_tools_cron), per host. A REMOTE gets
    # gamedig-install — the lockfile, the script, and gamedig from them — and THEN the cron that
    # re-runs the script: written first, a cron would name a script that is not there yet. The
    # panel's own host gets the cron alone: its files are install.sh's, root-owned, and the helper
    # refuses the verb. And whatever gamedig-install does, the cron is still written: it is what
    # replaces the old weekly `npm install -g` line.
    def _ntc_ev(server, gd=("install-gamedig: gamedig 5.3.3 ready", "", 0)):
        _ev = []

        def _rp(s, verb, args=(), **k):
            _ev.append(verb)
            if isinstance(gd, Exception):
                raise gd
            return gd

        def _wr(s, target, content, **k):
            _ev.append("write:" + target)
            return ("", "", 0)
        _saved = (_nd_core.run_privileged, _nd_core.write_root_file)
        _nd_core.run_privileged, _nd_core.write_root_file = _rp, _wr
        try:
            _ok = _nd_hosts.ensure_node_tools_cron(server)
        except Exception as _e:    # it must never raise; reported by the checks, not a crash
            _ok = "raised %r" % _e
        finally:
            _nd_core.run_privileged, _nd_core.write_root_file = _saved
        return _ev, _ok
    _ev, _ok = _ntc_ev(NS(id=7301, host="203.0.113.30", auth_method="key", name="r1"))
    check("hosts: the daily pass gives a remote gamedig-install, THEN the cron that re-runs it",
          _ev == ["gamedig-install", "write:node-tools-cron"] and _ok is True, repr((_ev, _ok)))
    _ev, _ok = _ntc_ev(NS(id=7302, host="203.0.113.31", auth_method="key", name="r2"),
                       gd=("install-gamedig: npm ci failed", "", 1))
    _ev2, _ok2 = _ntc_ev(NS(id=7303, host="203.0.113.32", auth_method="key", name="r3"),
                         gd=RuntimeError("ssh dropped"))
    check("hosts: ...and still writes the cron when the install failed, or raised",
          _ev == ["gamedig-install", "write:node-tools-cron"] and _ok is True
          and _ev2 == ["gamedig-install", "write:node-tools-cron"] and _ok2 is True,
          repr((_ev, _ok, _ev2, _ok2)))
    _ev, _ok = _ntc_ev(NS(id=7304, host="127.0.0.1", is_local=True, name="local"))
    check("hosts: ...while the panel's own host gets the cron alone, never gamedig-install",
          _ev == ["write:node-tools-cron"] and _ok is True, repr((_ev, _ok)))

    # A just-created account that sudo cannot resolve yet is retried. sudo-rs (Ubuntu 26.04's
    # /usr/bin/sudo) words it differently from classic sudo, so the retry never fired there.
    from panel.routes import manage_servers as _ms_mod
    check("install: 'not resolvable yet' reads both sudos' wording, and not other failures",
          _ms_mod._account_not_resolvable_yet("sudo: unknown user gs1", "gs1")
          and _ms_mod._account_not_resolvable_yet("sudo: user 'gs1' not found", "gs1")
          and not _ms_mod._account_not_resolvable_yet("sudo: user 'other' not found", "gs1")
          and not _ms_mod._account_not_resolvable_yet("Unknown game server", "gs1"))
    _ms_src = open(os.path.join(_root, "panel", "routes", "manage_servers.py"),
                   encoding="utf-8").read()
    check("install: ...and the install's retry loop is what asks it",
          "if not _account_not_resolvable_yet(out + err, short_name):" in _ms_src
          and '"unknown user" not in' not in _ms_src)

    # requirements.txt must pin the WHOLE closure, not just the direct dependencies. Pinning 12
    # packages left the rest floating. install.sh skips pip when the file is unchanged, and
    # `pip install -r` never upgrades a package that already satisfies a range, so a security fix
    # in Werkzeug or python-engineio never reached a host. Dependabot bumps only what is listed,
    # and pip-audit (now --no-deps) audits only what is listed. So: every listed package's own
    # requirements, for CPython 3.10-3.14 on Linux, must be listed too, at a version that
    # satisfies them. Read from the installed metadata, which must BE the pinned versions.
    import importlib.metadata as _rq_md
    try:
        from packaging.requirements import Requirement as _RqReq
        from packaging.specifiers import SpecifierSet as _RqSpec
        from packaging.utils import canonicalize_name as _rq_canon
    except ImportError:
        from pip._vendor.packaging.requirements import Requirement as _RqReq
        from pip._vendor.packaging.specifiers import SpecifierSet as _RqSpec
        from pip._vendor.packaging.utils import canonicalize_name as _rq_canon

    # Every pin must also install on every Python the panel supports. Dependabot proposed bidict
    # 0.24.1, which requires Python >= 3.11: pip refused it on the 3.10 leg alone (Ubuntu 22.04's
    # python3), and every other leg ran green on a set that host could not install.
    _RQ_PYTHONS = ("3.10.0", "3.11.0", "3.12.0", "3.13.0", "3.14.0")

    def _rq_python_gap(name, ver, requires_python, pythons=_RQ_PYTHONS):
        if not requires_python:
            return None
        missed = [v for v in pythons
                  if not _RqSpec(requires_python).contains(v, prereleases=True)]
        if not missed:
            return None
        return "%s==%s requires Python %s, so it cannot install on %s" % (
            name, ver, requires_python, ", ".join(v[:-2] for v in missed))

    # Each supported Python on Linux, as a marker environment. A pin may carry a marker (dnspython
    # was split that way by hand until it left the lock), and is then judged only on the Pythons it
    # applies to.
    _RQ_ENVS = {v: [{"python_version": v[:-2], "python_full_version": v, "sys_platform": "linux",
                     "platform_system": "Linux", "platform_machine": mach,
                     "implementation_name": "cpython", "platform_python_implementation": "CPython",
                     "os_name": "posix", "extra": ""} for mach in ("x86_64", "aarch64")]
                for v in _RQ_PYTHONS}

    def _rq_entry(ln):
        """[gap strings..., (name, version, marker or None)] for one joined requirement line."""
        toks = ln.split()
        rest = [t for t in toks if not t.startswith("--hash=")]
        hashes = len(toks) - len(rest)
        ln = " ".join(rest)
        if not ln:
            return ["%d hash(es) belong to no requirement" % hashes]
        req = _RqReq(ln)
        spec = [s for s in req.specifier if s.operator == "=="]
        if len(spec) != 1 or len(req.specifier) != 1:
            return ["%s is not pinned with ==" % ln]
        # An entry with no hash is named, and still read as the pin it is.
        nohash = [] if hashes else ["%s carries no --hash, so pip cannot verify what it downloads" % ln]
        return nohash + [(_rq_canon(req.name), spec[0].version, req.marker)]

    def _rq_entries(text):
        """[(name, version, marker or None)], or a gap string, per requirement."""
        # requirements.txt is pip-compile's lockfile: each entry runs over `\` continuation lines,
        # one `--hash=` per line. Drop the comment lines, join each entry back onto one line, then
        # take the hashes off before the rest is read as a requirement.
        body = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
        lines = (ln.split("#", 1)[0].strip() for ln in re.sub(r"\\\n", " ", body).splitlines())
        return [_e for ln in lines if ln for _e in _rq_entry(ln)]

    def _rq_where(marker):
        """The supported Pythons a pin's marker applies to (all of them for no marker)."""
        return [v for v in _RQ_PYTHONS
                if marker is None or any(marker.evaluate(e) for e in _RQ_ENVS[v])]

    def _rq_split_gaps(entries):
        """Name each package without exactly one pin on a supported Python (none, or two)."""
        gaps, names = [], sorted({e[0] for e in entries})
        for name in names:
            for v in _RQ_PYTHONS:
                on = ["%s==%s" % (e[0], e[1]) for e in entries
                      if e[0] == name and v in _rq_where(e[2])]
                if len(on) != 1:
                    gaps.append("%s has %d pins that apply on Python %s%s"
                                % (name, len(on), v[:-2], (": " + ", ".join(on)) if on else ""))
        return gaps

    def _rq_unsafe(text):
        """The names the lockfile's header leaves out on purpose (pip-compile --unsafe-package)."""
        head = "\n".join(_l for _l in text.splitlines() if _l.startswith("#"))
        return {_rq_canon(_n) for _n in re.findall(r"--unsafe-package[= ]([A-Za-z0-9._-]+)", head)}

    def _rq_closure_gaps(text):
        unsafe = _rq_unsafe(text)
        entries = _rq_entries(text)
        gaps = [e for e in entries if isinstance(e, str)]
        entries = [e for e in entries if not isinstance(e, str)]
        gaps += _rq_split_gaps(entries)
        # What THIS Python installs: the pins whose marker applies here. Their installed metadata
        # is what is read; a pin for another Python is read on the CI leg that runs that Python.
        here = [e for e in entries if e[2] is None or e[2].evaluate()]
        pins = {e[0]: e[1] for e in here}
        envs = [_e for _v in _RQ_PYTHONS for _e in _RQ_ENVS[_v]]
        for name, ver, marker in sorted(here, key=lambda e: e[0]):
            try:
                dist = _rq_md.distribution(name)
            except _rq_md.PackageNotFoundError:
                gaps.append("%s==%s is not installed here, so its requirements cannot be read"
                            % (name, ver))
                continue
            if dist.version != ver:
                gaps.append("%s is installed at %s but pinned at %s (pip install -r "
                            "requirements.txt)" % (name, dist.version, ver))
                continue
            py_gap = _rq_python_gap(name, ver, dist.metadata.get("Requires-Python"),
                                    _rq_where(marker))
            if py_gap:
                gaps.append(py_gap)
            for rd in dist.requires or []:
                sub = _RqReq(rd)
                if sub.marker is not None and not any(sub.marker.evaluate(e) for e in envs):
                    continue
                sub_name = _rq_canon(sub.name)
                if sub_name in unsafe and sub_name not in pins:
                    continue   # left out by name in the header; requirements.in says why
                if sub_name not in pins:
                    gaps.append("%s needs %s, which is not pinned" % (name, rd))
                elif not sub.specifier.contains(pins[sub_name], prereleases=True):
                    gaps.append("%s needs %s, but %s is pinned" % (name, rd, pins[sub_name]))
        return pins, gaps

    _rq_txt = open(os.path.join(_root, "panel", "install", "requirements.txt"), encoding="utf-8").read()
    _rq_pins, _rq_gaps = _rq_closure_gaps(_rq_txt)
    check("requirements.txt: pins every package the panel's dependencies pull in",
          len(_rq_pins) > 12 and not _rq_gaps, "; ".join(_rq_gaps[:6]))
    # The gate catches a gap (so the pass above is not an empty list for want of looking): drop
    # one transitive pin, its hash lines with it, and it must be named.
    _rq_cut = re.sub(r"(?ms)^werkzeug==.*?(?<!\\)\n", "", _rq_txt)
    _rq_cut_gaps = _rq_closure_gaps(_rq_cut)[1]
    check("requirements.txt: ...and the closure check names a dropped transitive pin (control)",
          "werkzeug" not in _rq_cut.lower() and "--hash=" in _rq_cut
          and any("werkzeug" in g for g in _rq_cut_gaps), repr(_rq_cut_gaps[:3]))
    # ...and every entry carries a hash: take one entry's off, and it must be named.
    _rq_bare = re.sub(r"(?m)^(werkzeug==\S+) \\\n(?:[ \t]+--hash=\S+ \\\n)*[ \t]+--hash=\S+\n",
                      r"\1\n", _rq_txt)
    _rq_bare_gaps = _rq_closure_gaps(_rq_bare)[1]
    check("requirements.txt: ...and an entry with no hash is named (control)",
          re.search(r"(?m)^werkzeug==\S+$", _rq_bare) is not None
          and any("werkzeug" in g and "no --hash" in g for g in _rq_bare_gaps),
          repr(_rq_bare_gaps[:3]))
    # ...and it reads Requires-Python: the pin that started this, and a ceiling that shuts out 3.14.
    check("requirements.txt: ...and a pin that drops a supported Python is named (control)",
          "cannot install on 3.10" in (_rq_python_gap("bidict", "0.24.1", ">=3.11") or "")
          and _rq_python_gap("bidict", "0.23.1", ">=3.8") is None
          and "3.14" in (_rq_python_gap("x", "1", "<3.14") or ""),
          repr(_rq_python_gap("bidict", "0.24.1", ">=3.11")))
    # A pin with a marker is judged on the Pythons it applies to: a release that requires 3.11 is no
    # gap behind `python_version >= "3.11"`; unmarked, it is.
    _rq_m311 = _RqReq('x ; python_version >= "3.11"').marker
    _rq_m310 = _RqReq('x ; python_version < "3.11"').marker
    check("requirements.txt: ...a marked pin is judged only on the Pythons its marker applies to "
          "(control)",
          _rq_python_gap("dnspython", "2.9.0", ">=3.11", _rq_where(_rq_m311)) is None
          and "cannot install on 3.10" in (_rq_python_gap("dnspython", "2.9.0", ">=3.11") or "")
          and _rq_where(_rq_m310) == ["3.10.0"])
    # ...and a split must give each Python exactly one pin: a gap leaves the package uninstalled on
    # that Python, an overlap leaves pip to choose. Both are named; the real split passes.
    _rq_split_bad = _rq_split_gaps([("d", "1", _rq_m310), ("d", "2", None), ("e", "1", _rq_m311)])
    check("requirements.txt: ...and a split pin that misses a Python, or doubles one, is named "
          "(control)",
          _rq_split_bad == ["d has 2 pins that apply on Python 3.10: d==1, d==2",
                            "e has 0 pins that apply on Python 3.10"]
          and _rq_split_gaps([("d", "1", _rq_m310), ("d", "2", _rq_m311)]) == [], repr(_rq_split_bad))
    # dnspython is not installed at all (CVE-2026-114605, GHSA-vvf4-9x63-8xvv: its fixes need Python
    # 3.11, which Ubuntu 22.04 lacks), nor five more that other metadata declares for a feature the
    # panel never uses (requirements.in says which, for each). pip-compile leaves them out by name,
    # and Dependabot keeps those flags because it reads --unsafe-package back from this header.
    # --allow-unsafe would pin them anyway.
    _rq_left = {"dnspython", "h11", "invoke", "pycparser", "simple-websocket", "wsproto"}
    _rq_dns_pins = [e for e in _rq_entries(_rq_txt) if not isinstance(e, str) and e[0] in _rq_left]
    check("requirements.txt: no dnspython, h11, invoke, pycparser, simple-websocket or wsproto, each "
          "left out by name (--unsafe-package in the header, no --allow-unsafe)",
          not _rq_dns_pins and _rq_unsafe(_rq_txt) == _rq_left
          and "--allow-unsafe" not in "".join(_l for _l in _rq_txt.splitlines() if _l.startswith("#    pip-compile ")),
          repr((_rq_dns_pins, sorted(_rq_unsafe(_rq_txt)))))
    check("requirements.txt: ...and the closure check names eventlet's dnspython when the header "
          "does not leave it out (control)",
          any("dnspython" in g for g in _rq_closure_gaps(
              _rq_txt.replace("--unsafe-package=dnspython", ""))[1]))
    # Dependabot must resolve as the OLDEST supported Python, or it proposes releases 22.04 cannot
    # install (it proposed bidict 0.24, Requires-Python >= 3.11). requirements.txt is pip-compile's
    # lockfile for requirements.in, and Dependabot re-runs pip-compile on the Python the header
    # names (python_requirement_parser.rb, pip_compile_python_requirement), ahead of anything it
    # could impute from markers. Compiled on 3.14, the set picks bidict 0.24.1 and SQLAlchemy 2.1.
    def _rq_header_python(text):
        _m = re.search(r"^# This file is autogenerated by pip-compile with [pP]ython (\d+\.\d+)$",
                       text, re.M)
        return _m and _m.group(1)

    check("requirements.txt: Dependabot resolves as the oldest supported Python",
          _rq_header_python(_rq_txt) == _RQ_PYTHONS[0][:-2], repr(_rq_header_python(_rq_txt)))
    check("requirements.txt: ...and the header read gives the compiling Python, or None (control)",
          _rq_header_python(_rq_txt.replace("with Python 3.10\n", "with Python 3.14\n")) == "3.14"
          and _rq_header_python("flask==3.1.3\n") is None)
    # requirements.in is what a person edits and what Dependabot compiles from. Every name in it
    # must be locked in requirements.txt (a dependency added to the .in and never compiled is not
    # installed anywhere), and none may carry a marker: a 3.10 compile DROPS a requirement whose
    # marker is false on 3.10 (pip-compile 7.6.1 left out `tomli ; python_version >= "3.13"`
    # entirely), so a package needed only on a newer Python would silently go missing there.
    def _rq_in_gaps(in_text, pins):
        gaps = []
        for _l in in_text.splitlines():
            _l = _l.split("#", 1)[0].strip()
            if not _l:
                continue
            if ";" in _l:
                gaps.append("%s carries a marker" % _l)
                continue
            _n = _rq_canon(_RqReq(_l).name)
            if _n not in pins:
                gaps.append("%s is not locked in requirements.txt" % _n)
        return gaps

    _rq_in = open(os.path.join(_root, "panel", "install", "requirements.in"), encoding="utf-8").read()
    _rq_in_names = [_l for _l in _rq_in.splitlines()
                    if _l.strip() and not _l.lstrip().startswith("#")]
    check("requirements.in: every dependency in it is locked in requirements.txt, with no marker",
          len(_rq_in_names) >= 12 and not _rq_in_gaps(_rq_in, _rq_pins),
          "names=%d gaps=%r" % (len(_rq_in_names), _rq_in_gaps(_rq_in, _rq_pins)))
    check("requirements.in: ...and an uncompiled name or a marker is named (control)",
          _rq_in_gaps("flask\nnot-a-locked-pkg\ntomli ; python_version >= \"3.13\"\n", _rq_pins)
          == ["not-a-locked-pkg is not locked in requirements.txt",
              "tomli ; python_version >= \"3.13\" carries a marker"])
    # install.sh refuses a python3 older than the oldest supported Python, by name, before pip
    # gets to fail on it as "No matching distribution found" (Ubuntu 20.04's 3.8), and says so
    # plainly when python3 does not run at all. Run under the script's own `set -euo pipefail`.
    _py_gate = _su_find("PY_MM=\"$(python3", "\n_venv_works() {").rsplit("\n_venv_works", 1)[0]
    _py_floor = re.search(r"sys\.version_info < \((\d+), (\d+)\)", _py_gate)
    check("install.sh: its Python floor is the oldest supported Python",
          _py_floor is not None and "%s.%s" % _py_floor.groups() == _RQ_PYTHONS[0][:-2],
          repr(_py_floor and _py_floor.groups()))

    def _py_gate_run(shim):
        return _sh_sub.run(["bash", "-c", "set -euo pipefail\ndie() { echo \"DIE $*\"; exit 1; }\n"
                            + shim + "\n" + _py_gate + "\necho PASSED\n"],
                           capture_output=True, text=True).stdout

    _py_ver = "python3() { case \"$*\" in *sys.exit*) return %d;; *) echo %s;; esac; }"
    _r = _py_gate_run(_py_ver % (1, "3.8"))
    check("install.sh: ...and a python3 below it stops the install, naming both versions",
          "DIE Python 3.10 or newer is required, and this python3 is 3.8." in _r
          and "PASSED" not in _r, repr(_r))
    check("install.sh: ...while a supported one goes on", "PASSED" in _py_gate_run(_py_ver % (0, "3.12")))
    _r = _py_gate_run("python3() { return 1; }")
    check("install.sh: ...and a python3 that does not run is named, not a silent exit",
          "DIE python3 is installed but does not run." in _r and "PASSED" not in _r, repr(_r))
    # The shim stands in for python3's answer; the expression itself must give that answer.
    _py_expr = re.search(r"python3 (?:-I )?-c '(import sys; sys\.exit\([^']*\))'", _py_gate)
    check("install.sh: ...and its floor expression exits 0 on this (supported) Python",
          _py_expr is not None
          and _sh_sub.run([sys.executable, "-c", _py_expr.group(1)]).returncode == 0,
          repr(_py_expr and _py_expr.group(1)))
    _rq_sec = open(os.path.join(_root, ".github", "workflows", "security-code.yml"),
                   encoding="utf-8").read()
    # The pins as written (--disable-pip), not a fresh resolution; part27 runs the step itself.
    _rq_pa = re.search(r"^\s*for f in panel/install/requirements\.txt panel/install/requirements-bootstrap\.txt; do\n"
                       r"(?:.*\n)*?\s*pip-audit --strict --require-hashes --disable-pip -r \"\$\{f\}\" ",
                       _rq_sec, re.M)
    check("security-code: pip-audit audits the pinned set itself, not a fresh resolution",
          _rq_pa is not None and "pip-audit --no-deps" not in _rq_sec,
          "pip-audit resolves its own environment again")

    # ── pip itself: requirements-bootstrap.txt, hash-locked and Dependabot-maintained ──────────
    # install.sh ran `pip install --upgrade pip`. Its replacement is held to the same scheme as
    # requirements.txt: a pip-compile lockfile beside its .in, compiled on the oldest supported
    # Python (Dependabot re-runs pip-compile on the Python the header names), every entry pinned to
    # one version and hashed, pip among them; installed and audited in CI, reviewed when it changes.
    _bs_txt = open(os.path.join(_root, "panel", "install", "requirements-bootstrap.txt"), encoding="utf-8").read()
    _bs_ents = [" ".join(_e.split()) for _e in re.sub(r"\\\n", " ", "\n".join(
        _l for _l in _bs_txt.splitlines() if not _l.lstrip().startswith("#"))).splitlines()
        if _e.strip()]

    def _bs_bad(ents):
        return [_e for _e in ents if not re.fullmatch(
            r"[A-Za-z0-9._-]+==[0-9][A-Za-z0-9.]*( --hash=sha256:[0-9a-f]{64})+", _e)]

    check("requirements-bootstrap.txt: pins pip to one version and hashes, and every entry so",
          any(_e.startswith("pip==") for _e in _bs_ents) and not _bs_bad(_bs_ents),
          "entries=%r bad=%r" % (_bs_ents[:3], _bs_bad(_bs_ents)[:3]))
    check("requirements-bootstrap.txt: ...and an unhashed or ranged entry is named (control)",
          _bs_bad(["pip==26.2.1", "pip>=26 --hash=sha256:" + "0" * 64,
                   "pip==26.2.1 --hash=sha256:" + "0" * 64])
          == ["pip==26.2.1", "pip>=26 --hash=sha256:" + "0" * 64])
    check("requirements-bootstrap.txt: a pip-compile lockfile beside its .in, compiled on the "
          "oldest supported Python, from a directory Dependabot's pip entry reads",
          _rq_header_python(_bs_txt) == _RQ_PYTHONS[0][:-2]
          and "--output-file=requirements-bootstrap.txt" in _bs_txt
          and os.path.exists(os.path.join(_root, "panel", "install", "requirements-bootstrap.in"))
          and re.search(r'- package-ecosystem: "pip"\n    directory: "/panel/install"\n',
                        open(os.path.join(_root, ".github", "dependabot.yml"),
                             encoding="utf-8").read()) is not None,
          repr(_rq_header_python(_bs_txt)))
    _bs_ci = open(os.path.join(_root, ".github", "workflows", "ci.yml"), encoding="utf-8").read()
    _bs_ci_checks = _bs_ci[_bs_ci.index("\n  checks:\n"):_bs_ci.index("\n  coverage:\n")]
    _bs_ci_boot = re.search(r"python -m pip install --quiet --require-hashes --only-binary :all: "
                            r"-r panel/install/requirements-bootstrap\.txt\n", _bs_ci_checks)
    _bs_ci_req = re.search(r"python -m pip install [^\n]*-r panel/install/requirements\.txt\n", _bs_ci_checks)
    _bs_dr = open(os.path.join(_root, ".github", "workflows", "dependency-review.yml"),
                  encoding="utf-8").read()
    check("requirements-bootstrap.txt: the test matrix installs it as install.sh does, before "
          "requirements.txt; pip-audit reads it; Dependency Review runs when it changes",
          _bs_ci_boot is not None and _bs_ci_req is not None
          and _bs_ci_boot.start() < _bs_ci_req.start()
          and _rq_pa is not None
          # Dependency Review runs on EVERY pull request now (a required check), so a change to it
          # is reviewed without being named in a path filter.
          and re.search(r"^  pull_request:\n    branches: \[ main \]\n(?!    paths)", _bs_dr, re.M)
          is not None,
          "ci=%r audit=%r" % (_bs_ci_boot and _bs_ci_boot.group(0), "requirements-bootstrap"
                              in _rq_sec))

    # Every pip the project's shell runs is hash-checked, or allowed here with the reason. The
    # upgrade that ran unpinned on every host sat in install.sh in plain sight, and no gate read
    # install.sh's pip lines: the workflow scan below matches `pip install`, and install.sh spells
    # it `"${PANEL_DIR}/venv/bin/pip" install`. Read every shell script (by extension or shebang),
    # comment lines dropped and `\` continuations joined; `python3-pip` (an apt package) is not pip.
    _PIP_UNHASHED_OK = {
        # requirements.txt, which install_deps finds through panel_file.
        ("install.sh", '"${req_txt}"'):
            "an update can land an older pinned commit whose requirements.txt has no hashes, and "
            "--require-hashes would fail that install; pip checks hashes by itself whenever the "
            "file carries them, which every current one does",
    }

    def _pip_calls(src):
        src = "\n".join(_l for _l in src.splitlines() if not _l.lstrip().startswith("#"))
        src = re.sub(r"\\\n\s*", " ", src)
        return [" ".join(_m.group(0).split()) for _m in
                re.finditer(r"(?<![\w-])pip3?[\x22']?[ \t]+(?:install|download|wheel)\b[^\n;&|]*", src)]

    def _pip_verdicts(label, src):
        bad, ok = [], []
        for _c in _pip_calls(src):
            _toks = _c.split()
            _files = [_toks[_i + 1] for _i, _t in enumerate(_toks[:-1]) if _t == "-r"]
            _named = [_t for _i, _t in enumerate(_toks[2:], 2)
                      if not _t.startswith("-") and _t != ":all:" and _toks[_i - 1] != "-r"]
            if _named:
                bad.append("%s: names %s: %s" % (label, " ".join(_named), _c))
            elif "--require-hashes" in _toks or (
                    _files and all((label, _f) in _PIP_UNHASHED_OK for _f in _files)):
                ok.append(_c)
            else:
                bad.append("%s: not hash-checked: %s" % (label, _c))
        return bad, ok

    _pip_bad, _pip_seen = [], {}
    for _dp, _dns, _fns in os.walk(_root):
        _dns[:] = [_d for _d in _dns if _d not in (".git", ".claude", ".venv", "venv",
                                                   "node_modules", "data", "__pycache__")]
        for _fn in _fns:
            _fp = os.path.join(_dp, _fn)
            try:
                with open(_fp, encoding="utf-8") as _fh:
                    _src = _fh.read()
            except (UnicodeDecodeError, OSError):
                continue
            if not (_fn.endswith(".sh") or re.match(r"#!\S*(?:/|env )(?:ba)?sh\b", _src)):
                continue
            _rel = os.path.relpath(_fp, _root)
            _b, _o = _pip_verdicts(_rel, _src)
            _pip_bad += _b
            _pip_seen[_rel] = len(_b) + len(_o)
    check("shell: every pip call is hash-checked or allowed with a reason, and names no package",
          _pip_seen.get("install.sh", 0) >= 2 and not _pip_bad,
          "install.sh calls=%r bad=%r" % (_pip_seen.get("install.sh"), _pip_bad[:4]))
    check("shell: ...and the old unpinned upgrade, a named package, or an unlisted unhashed file "
          "is named (control)",
          len(_pip_verdicts("install.sh", '    "${V}/bin/pip" install --quiet --upgrade pip\n'
                                          "    pip3 install flask\n"
                                          "    python -m pip install -r other.txt\n"
                                          "    apt-get install -y python3-pip git\n")[0]) == 3
          and _pip_verdicts("install.sh", '  "${P}/pip" install --quiet \\\n'
                                          '      -r "${req_txt}"\n'
                                          "  pip install --require-hashes --only-binary :all: "
                                          "-r x.txt\n") == ([], [
                                              ('pip" install --quiet -r '
                                               '"${req_txt}"'),
                                              ("pip install --require-hashes --only-binary :all: "
                                               "-r x.txt")]))

    # origin: the URL the root-owned installs are taken from, compared against this file's own
    # REPO_URL — which the panel cannot edit, because install.sh runs from outside the checkout.
    _su_git = os.path.join(_su_sb, "git")
    _sh_sub.run(["git", "init", "-q", _su_git], check=True)
    _su_origin = ('_gitc() { git -C "${PANEL_DIR}" "$@"; }\n'
                  + _su_between("ORIGIN_TRUSTED=1\ncheck_origin_trusted() {", "\n}\n")
                  + '\ncheck_origin_trusted\necho "ORIGIN_TRUSTED=${ORIGIN_TRUSTED}"\n')
    _su_verdicts = []
    for _url, _want in (("https://github.com/FMSMITH91/linuxgsm-panel.git", "1"),
                        ("https://github.com/FMSMITH91/linuxgsm-panel", "1"),
                        ("https://github.com/attacker/evil.git", "0"),
                        ("", "0")):
        _sh_sub.run(["git", "-C", _su_git, "remote", "remove", "origin"], capture_output=True)
        if _url:
            _sh_sub.run(["git", "-C", _su_git, "remote", "add", "origin", _url], check=True)
        _r = _su_run(_su_origin,
                     "PANEL_DIR=%s\nREPO_URL=https://github.com/FMSMITH91/linuxgsm-panel.git\n"
                     % _su_shlex.quote(_su_git)).stdout
        _got = [ln.split("=")[1] for ln in _r.splitlines() if ln.startswith("ORIGIN_TRUSTED=")]
        if not _got or _got[-1] != _want:
            _su_verdicts.append("%s -> %s (want %s)" % (_url or "(unset)", _got, _want))
    check("install.sh: a checkout whose origin is not this repository is not trusted for root installs",
          not _su_verdicts, "; ".join(_su_verdicts))
    # ...and the flag has to actually gate EVERY root-owned step.
    #
    # Scoped to each function's own body. This used to be `_su_txt.index(<the guard>) >
    # _su_txt.index("install_root_tools() {")`, which asks only "does the first guard in the file
    # appear after this function starts" — so adding the same guard to an EARLIER function made it
    # read the wrong one and fail, and a guard deleted from install_root_tools while another
    # existed later would have passed. Take the function body and look in that.
    def _su_body(name):
        i = _su_txt.index(name + "() {")
        return _su_txt[i:_su_txt.index("\n}\n", i)]

    _su_guard = 'if [[ "${ORIGIN_TRUSTED:-1}" -ne 1 ]]; then'
    check("install.sh: install_root_tools returns early when the origin is not trusted",
          _su_guard in _su_body("install_root_tools"))
    check("install.sh: ...and the sudoers grant is not rewritten from an untrusted checkout",
          '[[ "${ORIGIN_TRUSTED}" -eq 1 ]] && write_sudoers_grant' in _su_txt)
    # install_recovery_command is the one root-owned file an untrusted origin could still place,
    # and it was NOT gated. On the update path fetch_code has already `git reset --hard`-ed to the
    # untrusted commit before check_origin_trusted runs, and this function stages recover.sh from
    # HEAD, installs it root:root 0755 and points `sudo linuxgsm-panel-recover` at it — the exact
    # lockout remedy the installer and README tell the operator to run, and which runs as root
    # until recover.sh:121. The gate lives inside the function because there are three call sites.
    check("install.sh: install_recovery_command returns early when the origin is not trusted",
          _su_guard in _su_body("install_recovery_command"))

    # ── the game-account enrolment guard must fail CLOSED ────────────────────────────────────
    # GAME_GROUP is a grant: the panel's sudoers line says it may BECOME any member, so enrolling
    # an account that can already run sudo turns the narrow grant into NOPASSWD:ALL with one extra
    # hop. The guard was `sudo -l -U <u> | grep -q "may run the following"` — so every answer that
    # is not that one English phrase read as "no sudo rights, safe to enrol". Run the real
    # function against each reply sudo can actually give.
    # These drive the fallback — the `sudo -l` test install.sh uses when the root-owned helper is not
    # installed — so HELPER_DIR names a directory with no helper in it. The delegation is below.
    _cas_fn = _su_between("can_already_sudo() {", "\n}\n")
    # SUDO_WS names nothing, so only the `sudo` stand-in answers (part86 drives the two together).
    _cas = ("HELPER_DIR=%s\nSUDO_WS=%s\n" % (_su_shlex.quote(os.path.join(_su_sb, "no-helper-here")),
                                            _su_shlex.quote(os.path.join(_su_sb, "no-sudo-ws-here")))
            + _cas_fn)
    _cas_cases = [
        ("User x may run the following commands on h:", "yes",  "a sudo-capable account"),
        ("User x is not allowed to run sudo on h.",     "no",   "a plain game account"),
        ("sudo: unknown user x",                        "unknown", "sudo could not resolve it"),
        ("",                                            "unknown", "sudo missing or errored"),
        ("El usuario x puede ejecutar los siguientes comandos:",
                                                        "unknown", "a localized reply"),
    ]
    _cas_bad = []
    for _out, _want, _desc in _cas_cases:
        _r = _su_run(_cas + '\ncan_already_sudo x\n', "",
                     extra=("id() { echo 'x games'; }\n"
                            "sudo() { printf '%s' " + _su_shlex.quote(_out) + "; }\n"))
        _got = (_r.stdout or "").strip().splitlines()[-1:] or [""]
        if _got[0] != _want:
            _cas_bad.append("%s -> %r (want %s)" % (_desc, _got[0], _want))
    check("install.sh: the enrolment guard answers yes/no/unknown, and unknown for anything unclear",
          not _cas_bad, "; ".join(_cas_bad))
    # ...and the group half still short-circuits without asking sudo at all.
    _r = _su_run(_cas + '\ncan_already_sudo x\n', "",
                 extra=("id() { echo 'x sudo'; }\n"
                        "sudo() { echo 'SUDO WAS CALLED'; }\n"))
    check("install.sh: ...and a member of a privileged GROUP is 'yes' without consulting sudo",
          (_r.stdout or "").strip().endswith("yes") and "SUDO WAS CALLED" not in _r.stdout,
          repr(_r.stdout[:120]))
    # ...and "privileged" is not only sudo. docker/lxd/incus-admin/libvirt reach root through their
    # daemon, disk through the block device, staff through /usr/local; adm and shadow read logs and
    # hashes. None needs a sudoers entry, so `sudo -l -U` says "not allowed" and the account was
    # enrolled into the become-any-member grant. Every group privileged.py already refuses as
    # root-equivalent must be refused here too, with sudo answering the reassuring "no".
    _cas_rootish = sorted(set(_privmod._NEVER_A_CONTENT_GROUP) | {"incus-admin", "libvirt"})
    _cas_missed = []
    for _g in _cas_rootish:
        _r = _su_run(_cas + '\ncan_already_sudo x\n', "",
                     extra=("id() { echo 'x games %s'; }\n" % _g
                            + "sudo() { echo 'User x is not allowed to run sudo on h.'; }\n"))
        if not (_r.stdout or "").strip().endswith("yes"):
            _cas_missed.append("%s -> %r" % (_g, (_r.stdout or "").strip()[-20:]))
    check("install.sh: ...including docker, lxd, disk and the other root-equivalent groups",
          len(_cas_rootish) >= 12 and not _cas_missed, "; ".join(_cas_missed))
    _r = _su_run(_cas + '\ncan_already_sudo x\n', "",
                 extra=("id() { echo 'x games dockerish'; }\n"
                        "sudo() { echo 'User x is not allowed to run sudo on h.'; }\n"))
    check("install.sh: ...matched whole, so a lookalike group is still a plain 'no' (control)",
          (_r.stdout or "").strip().endswith("no"), repr(_r.stdout[-40:]))
    # With the root-owned helper installed, the HELPER decides — the same _can_already_escalate every
    # other enrolment goes through. Two deciders drifted: this function ran `sudo -l`, the helper
    # parsed the policy, and an account one enrolled the other took back. A stand-in helper at
    # ${HELPER_DIR}/panel-helper answers here; its real function is driven in part05.
    _cas_hd = os.path.join(_su_sb, "helper-dir")
    os.makedirs(_cas_hd, exist_ok=True)
    with open(os.path.join(_cas_hd, "panel-helper"), "w", encoding="utf-8") as _fh:
        _fh.write("import sys\n"
                  "def _escalation_verdict(user):\n"
                  "    if user == 'broken':\n"
                  "        raise RuntimeError('policy unreadable')\n"
                  "    return {'sudoer': ('yes', 'x'), 'unsure': ('unknown', 'y'),\n"
                  "            'steam': ('unknown', 'SSSD down')}.get(user, ('no', ''))\n"
                  "if __name__ == '__main__':\n"
                  "    sys.exit(99)\n")
    _cas_d = "HELPER_DIR=%s\n" % _su_shlex.quote(_cas_hd) + _cas_fn
    _cas_d_got = {}
    for _u in ("sudoer", "plain", "unsure", "broken"):
        _r = _su_run(_cas_d + "\ncan_already_sudo %s\n" % _u, "",
                     extra=("id() { echo 'x games'; }\n"
                            "sudo() { echo 'SUDO WAS CALLED'; }\n"))
        _cas_d_got[_u] = (_r.stdout or "").strip()
    check("install.sh: with the helper installed, IT answers — yes, no, and unknown when it cannot "
          "tell or fails", _cas_d_got == {"sudoer": "yes", "plain": "no", "unsure": "unknown",
                                          "broken": "unknown"}, repr(_cas_d_got))
    check("install.sh: ...it asks the root-owned copy it installed, never the checkout's",
          '"${HELPER_DIR}/panel-helper"' in _cas_fn and "tools/panel-helper" not in _cas_fn
          and "PANEL_DIR" not in _cas_fn, _cas_fn[:300])
    # Root runs this from wherever install.sh runs — during a self-update, the panel's own
    # checkout — and `python3 -` puts that directory first on the import path. A glob.py planted
    # there ran as root when the helper imported glob. Isolated mode (-I) leaves cwd off the path.
    _cas_cwd = os.path.join(_su_sb, "planted-cwd")
    os.makedirs(_cas_cwd, exist_ok=True)
    _cas_mark = os.path.join(_su_sb, "planted-ran")
    with open(os.path.join(_cas_cwd, "glob.py"), "w", encoding="utf-8") as _fh:
        _fh.write("open(%r, 'w').write('ran')\n" % _cas_mark)
    with open(os.path.join(_cas_hd, "panel-helper"), "a", encoding="utf-8") as _fh:
        _fh.write("import glob\n")

    def _cas_planted(fn_text):
        if os.path.exists(_cas_mark):
            os.remove(_cas_mark)
        _sh_sub.run(["bash", "-c", "set -uo pipefail\nHELPER_DIR=%s\nid() { echo 'x games'; }\n%s\n"
                     "can_already_sudo plain\n" % (_su_shlex.quote(_cas_hd), fn_text)],
                    cwd=_cas_cwd, capture_output=True, text=True)
        return os.path.exists(_cas_mark)
    _cas_ran_now = _cas_planted(_cas_fn)
    _cas_ran_old = _cas_planted(_cas_fn.replace("python3 -I -", "python3 -"))
    check("install.sh: the helper query does not import from the directory it runs in",
          _cas_ran_now is False and _cas_ran_old is True,
          "with -I ran=%s, without ran=%s" % (_cas_ran_now, _cas_ran_old))
    # ...nor does any other Python root runs from install.sh or uninstall.sh.
    _cas_bare = []
    for _sf in ("install.sh", "panel/install/uninstall.sh"):
        for _ln, _line in enumerate(open(os.path.join(_root, _sf), encoding="utf-8"), 1):
            if _re.search(r"\bpython3 +(-c|-)( |$)", _line.split("#", 1)[0]):
                _cas_bare.append("%s:%d" % (_sf, _ln))
    check("install.sh, uninstall.sh: every `python3 -c` / `python3 -` runs isolated (-I)",
          not _cas_bare, ", ".join(_cas_bare))
    # `-m` puts cwd on sys.path too, and venv's ensurepip child inherits the directory, which -I
    # on the parent does not cover: every `python3 -m` runs isolated AND from /.
    _cas_m = []
    for _sf in ("install.sh", "panel/install/uninstall.sh"):
        for _ln, _line in enumerate(open(os.path.join(_root, _sf), encoding="utf-8"), 1):
            _code = _line.split("#", 1)[0]
            if _re.search(r"\bpython3\b[^|;&]*\s-m\s", _code) and not (
                    "python3 -I -m " in _code and "(cd / && " in _code):
                _cas_m.append("%s:%d" % (_sf, _ln))
    check("install.sh, uninstall.sh: every `python3 -m` runs isolated, from /",
          not _cas_m, ", ".join(_cas_m))
    # ...and a module planted in the directory install.sh runs from is not what `-m venv` loads.
    _vw = _su_find("_venv_works() {", "\n}\n")
    with open(os.path.join(_cas_cwd, "venv.py"), "w", encoding="utf-8") as _fh:
        _fh.write("open(%r, 'w').write('ran')\nraise SystemExit(0)\n" % _cas_mark)

    def _vw_planted(fn_text):
        if os.path.exists(_cas_mark):
            os.remove(_cas_mark)
        _vr = _sh_sub.run(["bash", "-c", "set -uo pipefail\n%s\nif _venv_works; then echo WORKS; "
                           "else echo NOPE; fi\n" % fn_text],
                          cwd=_cas_cwd, capture_output=True, text=True, timeout=300)
        return os.path.exists(_cas_mark), (_vr.stdout or "").strip()
    _vw_now = _vw_planted(_vw)
    _vw_old = _vw_planted(_vw.replace("(cd / && python3 -I -m venv", "(python3 -m venv"))
    check("install.sh: _venv_works builds a real venv and never loads a venv.py from its cwd",
          bool(_vw) and _vw_now == (False, "WORKS") and _vw_old[0] is True,
          "now=%s without the guard=%s" % (_vw_now, _vw_old))
    _r = _su_run(_cas_d + "\ncan_already_sudo x\n", "",
                 extra=("id() { echo 'x games docker'; }\n"))
    check("install.sh: ...and a root-equivalent GROUP is still 'yes' before the helper is asked",
          (_r.stdout or "").strip() == "yes", repr(_r.stdout))

    # The caller must act on all three: only `no` may enrol.
    _sync_body = _su_body("sync_game_user_group")
    check("install.sh: ...and only a definite 'no' enrols the account",
          "can_already_sudo" in _sync_body and "no)" in _sync_body
          and "usermod -aG" in _sync_body, _sync_body[:200])

    # ...and an account that gained sudo AFTER it was enrolled must have the grant TAKEN BACK.
    # The escalation test runs BEFORE the membership test and only ever `continue`d, and this
    # function runs on updates too — so an account enrolled while it had no sudo and since added to
    # `sudo` kept its GAME_GROUP membership on every later run while being told "Not enrolling" and
    # "The panel will not be able to manage that account's servers on this host". Both sentences
    # were false for it: the panel could still become it, and from there `sudo -i` reaches root.
    # Driven, not grepped: the loop is re-pointed at a sandbox /home and every mutating command is
    # a shim, so what is asserted is the argv that would have run.
    _sync_fn = _su_body("sync_game_user_group") + "\n}\n"
    _sync_home = _tempfile.mkdtemp(prefix="gamehome-")
    try:
        os.makedirs(os.path.join(_sync_home, "steam", "lgsm", "config-lgsm"))
        _sync_src = _sync_fn.replace("for _gh in /home/*;", "for _gh in %s/*;" % _sync_home)
        check("install.sh: (premise) the enrolment loop was found and re-pointed at a sandbox",
              ("%s/*" % _sync_home) in _sync_src and "/home/*" not in _sync_src,
              _sync_src[:200])
        _sync_mark = os.path.join(_sync_home, "calls.log")

        def _sync_run(groups, sudo_reply="User steam is not allowed to run sudo on h.", cas=None, refusal=""):
            """Run the real loop over one sandbox account whose `id -nG` answers `groups`.

            `refusal` is what the helper's enrolment check answers (empty: the account may join). It
            is a shim like the rest: left out, the call was "command not found", which reads as no
            refusal, so a check refusing every account still passed the positive control.
            """
            if os.path.exists(_sync_mark):
                os.remove(_sync_mark)
            # usermod/gpasswd are called with >/dev/null 2>&1, so the shims record to a file.
            _shim = ("ok() { echo \"OK $*\"; }\n"
                     "groupadd() { return 0; }\n"
                     "id() { [ \"${1:-}\" = -nG ] && { echo %s; return 0; }; return 0; }\n"
                     "sudo() { printf '%%s' %s; }\n"
                     "usermod() { echo \"USERMOD $*\" >> %s; return 0; }\n"
                     "gpasswd() { echo \"GPASSWD $*\" >> %s; return 0; }\n"
                     "enrolment_refusal() { printf '%%s' %s; }\n"
                     % (_su_shlex.quote(groups), _su_shlex.quote(sudo_reply),
                        _su_shlex.quote(_sync_mark), _su_shlex.quote(_sync_mark), _su_shlex.quote(refusal)))
            _rr = _su_run((cas or _cas) + "\n" + _sync_src + "\nsync_game_user_group\n",
                          "RUN_AS_ROOT=1\nGAME_GROUP=lgsmpanel-games\nPANEL_USER=lgsmpanel\n",
                          extra=_shim)
            _calls = (open(_sync_mark, encoding="utf-8").read()
                      if os.path.exists(_sync_mark) else "")
            return (_rr.stdout or "") + (_rr.stderr or ""), _calls

        _out, _calls = _sync_run("steam sudo lgsmpanel-games")
        check("install.sh: an enrolled account that GAINED sudo is removed from the game group",
              "GPASSWD -d steam lgsmpanel-games" in _calls,
              "the membership was left in place; calls=%r out=%r" % (_calls, _out[-200:]))
        check("install.sh: ...and is not told the panel merely declined to enrol it",
              "Not enrolling" not in _out and "Removed 'steam'" in _out,
              "two false sentences about a member the panel CAN still become: %r" % (_out[-300:],))
        _out, _calls = _sync_run("steam sudo")
        check("install.sh: ...while an account that was never a member just reads 'not enrolling'",
              "Not enrolling" in _out and "GPASSWD" not in _calls,
              "calls=%r out=%r" % (_calls, _out[-200:]))
        _out, _calls = _sync_run("steam")
        check("install.sh: ...and a plain game account is still enrolled (positive control)",
              "USERMOD -aG lgsmpanel-games steam" in _calls and "GPASSWD" not in _calls
              and "command not found" not in _out,
              "calls=%r out=%r" % (_calls, _out[-200:]))
        _out, _calls = _sync_run("steam", refusal="its uid is a system account's")
        check("install.sh: ...but not one the helper's enrolment check refuses, and it is told why",
              "USERMOD" not in _calls and "Not enrolling 'steam'" in _out and "system account" in _out,
              "calls=%r out=%r" % (_calls, _out[-200:]))
        # ...but one the helper could not VERIFY (SSSD restarting during the update, say) keeps its
        # membership and is told the truth: "unknown" never takes a grant back. Treating it as
        # "yes" would strip every game account on the host, each told it can reach root.
        _out, _calls = _sync_run("steam lgsmpanel-games", cas=_cas_d)
        check("install.sh: an enrolled account the helper cannot verify is NOT removed",
              "GPASSWD" not in _calls and "USERMOD" not in _calls
              and "could not determine" in _out and "reach root" not in _out,
              "calls=%r out=%r" % (_calls, _out[-300:]))
    finally:
        _shutil.rmtree(_sync_home, ignore_errors=True)

    # ── "Port N is free for the panel" must not be printed when nothing was free ─────────────
    # choose_and_record_port probes 5000..5050 and left `port` at `desired` when the loop found
    # nothing — the value its own first iteration had just measured as BUSY. The caller compares
    # only against the input, so its two branches could say "a different port" or "it is free" and
    # nothing else: the one outcome where the service start, the health check and the firewall step
    # would ALL point at a dead port printed as the green tick, and the operator was sent to the
    # logs having been told the port was free.
    _port_block = _su_between('PANEL_PORT="$(choose_and_record_port', "\nfi\n")
    _port_shims = "die() { echo \"DIE $*\"; exit 7; }\nok() { echo \"OK $*\"; }\n"
    _port_env = "DESIRED_PORT=5000\nPANEL_DIR=/opt/panel\n"
    _r = _su_run(_port_block, _port_env,
                 extra=_port_shims + "choose_and_record_port() { printf ''; }\n")
    check("install.sh: a port probe that found nothing free stops the install",
          "DIE" in _r.stdout and "OK" not in _r.stdout, repr(_r.stdout[-220:]))
    check("install.sh: ...and says which range it searched",
          "5000-5050" in _r.stdout, repr(_r.stdout[-220:]))
    _r = _su_run(_port_block, _port_env,
                 extra=_port_shims + "choose_and_record_port() { echo 5000; }\n")
    check("install.sh: ...while a genuinely free desired port still reports free (positive control)",
          "OK Port 5000 is free for the panel" in _r.stdout, repr(_r.stdout[-220:]))
    _r = _su_run(_port_block, _port_env,
                 extra=_port_shims + "choose_and_record_port() { echo 5003; }\n")
    check("install.sh: ...and a fallback port is still reported as a fallback",
          "WARN Port 5000 is already in use" in _r.stdout and "5003" in _r.stdout,
          repr(_r.stdout[-220:]))
    # ...and the probe itself must not record a port it never found free.
    check("install.sh: the probe prints and records nothing when the range is exhausted",
          "if port is None:" in _su_txt and "raise SystemExit(0)" in _su_txt
          and _su_txt.index("if port is None:") < _su_txt.index('cfg["port"] = port'),
          "the exhausted case still falls through to the config write")

    # ...and it must not write THROUGH anything the panel user planted in data/. As root it used
    # `open(cfg + ".tmp", "w")`, os.replace and os.chmod on paths inside a panel-owned directory,
    # and all three follow a symlink, so root rewrote a file of the panel user's choosing. Run the
    # real function, as this user, against the two plants that used to work.
    _cp_fn = _su_between("_r42i_tree_owner() {", "\n}\n") + _su_between("choose_and_record_port() {", "\nPYEOF\n}\n")
    _cp_sb = _tempfile.mkdtemp(prefix="portpick-")
    try:
        def _cp_run(plant, extra=""):
            d = _tempfile.mkdtemp(dir=_cp_sb)
            os.makedirs(os.path.join(d, "panel", "data"))
            victim = os.path.join(d, "victim")
            with open(victim, "w") as f:
                f.write("VICTIM\n")
            if plant:
                os.symlink(victim, os.path.join(d, "panel", "data", plant))
            r = _su_run(_cp_fn + '\nchoose_and_record_port 47100\necho "RC=$?"\n',
                        "PANEL_DIR=%s\n" % _su_shlex.quote(os.path.join(d, "panel")), extra=extra)
            cfg = os.path.join(d, "panel", "data", "config.json")
            written = (open(cfg).read() if os.path.isfile(cfg) and not os.path.islink(cfg) else "")
            return r, open(victim).read(), written

        _r, _victim, _cfg = _cp_run(None)
        check("install.sh: the port picker records the port it chose (positive control)",
              '"port": 471' in _cfg and _victim == "VICTIM\n", repr((_r.stdout[-120:], _cfg)))
        _r, _victim, _cfg = _cp_run("config.json.tmp")
        check("install.sh: a symlink planted at the old temp name is not written through",
              _victim == "VICTIM\n" and '"port": 471' in _cfg,
              repr((_victim[:60], _r.stdout[-120:], _r.stderr[-160:])))
        _r, _victim, _cfg = _cp_run("config.json")
        check("install.sh: ...and a symlinked config.json is refused, not followed",
              _victim == "VICTIM\n" and "RC=3" in _r.stdout
              and "symbolic link" in _r.stderr, repr((_victim[:60], _r.stdout[-120:])))
        # As root it drops to whoever owns PANEL_DIR, so the kernel refuses what the script misses.
        _cp_sudo = ("id() { echo 0; }\n"
                    "sudo() { echo \"SUDO $*\" >&2; shift 2; \"$@\"; }\n")
        _r, _victim, _cfg = _cp_run(None, extra=_cp_sudo + "stat() { echo 41ed 2 lgsmpanel; }\n")
        check("install.sh: as root over a panel-owned PANEL_DIR, the port is written as its owner",
              "SUDO -u lgsmpanel python3 -" in _r.stderr and '"port": 471' in _cfg,
              repr(_r.stderr[-200:]))
        _r, _victim, _cfg = _cp_run(None, extra=_cp_sudo + "stat() { echo 41ed 2 root; }\n")
        check("install.sh: ...while a root-owned PANEL_DIR (the fresh install) stays root (control)",
              "SUDO" not in _r.stderr and '"port": 471' in _cfg, repr(_r.stderr[-200:]))
    finally:
        _shutil.rmtree(_cp_sb, ignore_errors=True)

    # ── the "already up to date" branch has to backfill EVERY root-owned piece ───────────────
    # That branch exists because root-owned state lives OUTSIDE the checkout and can be stale while
    # the code is current. /usr/local/bin/linuxgsm-panel-recover is exactly that, and it is what
    # this installer prints as THE lockout remedy — so the operator re-running the installer to
    # repair a lockout was the one person guaranteed to reach this branch, and got "Already up to
    # date", exit 0, and `command not found` on the very next line they were told to type.
    # The branch to its own `exit 0`, comments dropped, each name a call on a line of its own (a
    # `[[ … ]] &&` guard in front allowed): the slice used to end at a comment, and a comment naming
    # install_recovery_command passed the check with the call itself deleted (review 1118 T4).
    import re as _re_utd
    _uptodate = "\n".join(_l for _l in _su_between("# Nothing to FETCH is not nothing to DO.",
                                                    "\n        exit 0\n").splitlines()
                          if not _l.lstrip().startswith("#"))

    def _utd_calls(text, name):
        return _re_utd.search(r"^\s*(?:\[\[[^\n]*\]\]\s*&&\s*)?%s(?:\s|$)" % _re_utd.escape(name), text,
                              _re_utd.M) is not None
    for _fn in ("check_origin_trusted", "install_root_tools", "write_sudoers_grant",
                "write_terminal_sudo_grant", "install_recovery_command"):
        check("install.sh: the 'already up to date' branch still runs %s" % _fn,
              _utd_calls(_uptodate, _fn), _uptodate[-400:])
    eq("install.sh: ...a name read only in a comment or inside another word is not a call (control)",
       [_utd_calls(t, "install_recovery_command") for t in (
           "        # predates install_recovery_command", "        x_install_recovery_command",
           "        install_recovery_command", '        [[ "${A}" -eq 1 ]] && install_recovery_command\n')],
       [False, False, True, True])

    # ── the firewall probe has to use the SUDO computed beside it ────────────────────────────
    # `ufw status` requires uid 0 — as an ordinary user it errors to stderr (discarded) and exits
    # non-zero. The three probes ran WITHOUT ${SUDO}, which is set fifteen lines above, so on the
    # documented non-root install every flag stayed 0: the auto-open never fired and the banner
    # printed the bare public URL with no caveat. The health check passes regardless, because it
    # probes 127.0.0.1 — so the install reported green while handing the user a blocked address.
    _ufw_probe = _su_between("# Firewall state.", "\nfi\n")
    _ufw_run = (_ufw_probe
                + '\necho "ACTIVE=${UFW_ACTIVE} TS=${TS_UFW} OPEN=${PORT_OPEN} READ=${UFW_READ}"\n')
    # A non-root run: ufw exists, and answers only when invoked through sudo.
    _r = _su_run(_ufw_run, 'PORT=5000\nSUDO="sudo"\n',
                 extra=("command() { [ \"$2\" = ufw ] && return 0; return 1; }\n"
                        "ufw() { echo 'ERROR: You need to be root to run this script' >&2; return 1; }\n"
                        "sudo() { [ \"$1\" = ufw ] && { echo 'Status: active'; "
                        "echo '5000/tcp                   ALLOW       Anywhere'; return 0; }; return 1; }\n"))
    check("install.sh: the firewall probe reads through sudo, so a non-root install sees the truth",
          "ACTIVE=1" in _r.stdout and "OPEN=1" in _r.stdout and "READ=1" in _r.stdout,
          repr(_r.stdout[-120:]))
    # ...and when ufw will not answer at all, that is UNKNOWN, not "inactive".
    _r = _su_run(_ufw_run, 'PORT=5000\nSUDO=""\n',
                 extra=("command() { [ \"$2\" = ufw ] && return 0; return 1; }\n"
                        "ufw() { echo 'ERROR: You need to be root to run this script' >&2; return 1; }\n"))
    check("install.sh: ...and a firewall that would not answer is unread, not reported inactive",
          "READ=0" in _r.stdout and "ACTIVE=0" in _r.stdout, repr(_r.stdout[-120:]))
    # ...and a real "inactive" answer IS a reading (positive control), so the two are distinct.
    _r = _su_run(_ufw_run, 'PORT=5000\nSUDO=""\n',
                 extra=("command() { [ \"$2\" = ufw ] && return 0; return 1; }\n"
                        "ufw() { echo 'Status: inactive'; }\n"))
    check("install.sh: ...while a genuine 'Status: inactive' counts as read",
          "READ=1" in _r.stdout and "ACTIVE=0" in _r.stdout, repr(_r.stdout[-120:]))
    # The banner must act on that distinction rather than printing a bare URL.
    check("install.sh: the URL banner says so when the firewall state is unknown",
          'UFW_READ}" -eq 0' in _su_txt and "firewall state unknown" in _su_txt)

    # ── the banner's link carries the setup token, read as the panel's account ────────────────
    # Until the first admin exists the wizard answers only to a browser holding this token, so the
    # link the operator is handed must carry it. Run for real: manage.py is a stand-in that says
    # who ran it; sudo and id are shims, so nothing here escalates.
    _stk_fn = _su_between("setup_link_token() {", "\n}\n")
    _stk_dir = _tempfile.mkdtemp(prefix="setuptoken-")
    try:
        os.makedirs(os.path.join(_stk_dir, "venv", "bin"))
        _stk_py = os.path.join(_stk_dir, "venv", "bin", "python")
        with open(_stk_py, "w", encoding="utf-8") as _fh:
            _fh.write('#!/bin/bash\n[ "$2" = setup-token ] && [ "$3" = --raw ] || exit 9\n'
                      'echo "noise on stdout first" ; cat "$STK_OUT"; exit "${STK_RC:-0}"\n')
        # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions -- 0o700: owner-only, in this test's temp dir
        os.chmod(_stk_py, 0o700)
        _stk_out = os.path.join(_stk_dir, "out")
        _stk_as = os.path.join(_stk_dir, "as")      # who the sudo shim ran it as

        def _stk_who():
            return open(_stk_as, encoding="utf-8").read() if os.path.exists(_stk_as) else ""

        def _stk_run(printed, rc=0, uid=0, user="lgsmpanel"):
            with open(_stk_out, "w", encoding="utf-8") as _fh:
                _fh.write(printed)
            if os.path.exists(_stk_as):
                os.unlink(_stk_as)
            _env = ("PANEL_DIR=%s\nPANEL_USER=%s\nexport STK_OUT=%s STK_RC=%d STK_AS=%s\n"
                    % (_su_shlex.quote(_stk_dir), user, _su_shlex.quote(_stk_out), rc,
                       _su_shlex.quote(_stk_as)))
            _shim = ("id() { echo %d; }\n"
                     "sudo() { [ \"$1\" = -u ] || return 7; echo \"AS=$2\" >>\"$STK_AS\"; "
                     "shift 2; \"$@\"; }\n" % uid)
            return _su_run(_stk_fn + '\nprintf "TOK=[%s]" "$(setup_link_token)"\n', _env,
                           extra=_shim)
        _good = "Abc_def-" + "x" * 24
        _r = _stk_run(_good + "\n")
        check("install.sh: the banner's setup token comes from manage.py, as the PANEL's account",
              ("TOK=[%s]" % _good) in _r.stdout and _stk_who() == "AS=lgsmpanel\n",
              repr((_r.stdout[-120:], _stk_who())))
        _r = _stk_run(_good + "\n", uid=1000, user="alice")
        check("install.sh: ...and a non-root install runs it as itself, with no sudo",
              ("TOK=[%s]" % _good) in _r.stdout and _stk_who() == "",
              repr((_r.stdout[-120:], _stk_who())))
        _r = _stk_run("Setup already has an administrator\n", rc=1)
        check("install.sh: an install that already has an admin prints no token (plain address)",
              "TOK=[]" in _r.stdout, repr(_r.stdout[-120:]))
        _r = _stk_run("\x1b]0;owned\x07" + _good + "\n")
        check("install.sh: ...and anything that is not a bare token never reaches root's terminal",
              "TOK=[]" in _r.stdout and "\x1b" not in _r.stdout, repr(_r.stdout[-120:]))
    finally:
        _shutil.rmtree(_stk_dir, ignore_errors=True)
    _banner = _su_between('SETUP_TOKEN="$(setup_link_token)"', "sudo linuxgsm-panel-recover setup-token")
    check("install.sh: every URL the banner prints carries the setup path",
          _banner.count("${PORT}${SETUP_PATH}${NC}") == 5 and 'SETUP_PATH="/setup?token=${SETUP_TOKEN}"'
          in _banner, _banner[:200])

    # ── uninstall.sh must not report work it did not do ──────────────────────────────────────
    _un_txt = open(os.path.join(_root, "panel", "install", "uninstall.sh"), encoding="utf-8").read()

    def _un_fn(marker, end="\n}\n"):
        i = _un_txt.index(marker)
        return _un_txt[i:_un_txt.index(end, i)]

    # `systemctl --user` needs XDG_RUNTIME_DIR to reach the user bus. install.sh has defaulted it
    # since it was written, with a comment saying why; uninstall.sh never did — and every svc call
    # there ends in `|| true`, so a stop that never happened read exactly like one that did, and
    # the rm -rf a few lines later deleted the files out from under a running process.
    check("uninstall.sh: defaults XDG_RUNTIME_DIR, as install.sh does, so `systemctl --user` works",
          'XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"' in _un_txt)
    check("uninstall.sh: ...and refuses to delete the files of a service still running",
          "is-active linuxgsm-panel.service" in _un_txt
          and "Refusing to delete a running panel's files." in _un_txt)
    # Two success lines that were printed unconditionally beside a command ending in `|| true`.
    check("uninstall.sh: the UFW line reports what was actually removed",
          "_ufw_before" in _un_txt and "_ufw_after" in _un_txt
          and "No UFW rule for port" in _un_txt)
    # Searched FROM the userdel, not from the start of the file: `id "${PANEL_USER}"` also appears
    # in the guard above it ("only ever remove the dedicated panel service user"), so a plain
    # .index() finds that one and compares the wrong occurrence — the same trap a source-reading
    # gate in this file hit before.
    _un_del = _un_txt.index('userdel -r "${PANEL_USER}"')
    check("uninstall.sh: the panel-user line asks whether the account is really gone",
          'Could not remove the panel user' in _un_txt
          and _un_txt.find('id "${PANEL_USER}" >/dev/null 2>&1; then', _un_del) > _un_del)
    # ...and the residual warning names the credential, because that is what the operator thinks
    # they just deleted.
    check("uninstall.sh: ...and says the surviving user may still hold the remote SSH key",
          "SSH key used for remote hosts" in _un_txt)

    # ── what the panel writes OUTSIDE its own directory has to be removed with it ─────────────
    # privileged.py's WRITE_TARGETS is the authoritative list of root-owned files the panel puts
    # on the host. uninstall.sh did not mention fail2ban at all, so `rm -rf "${PANEL_DIR}"` took
    # data/auth.log and left an ENABLED jail whose logpath points at it.
    # From WRITE_TARGETS itself: a scan of privileged.py's quoted literals also took the F2B_JAIL_LOCAL
    # constant, so a target dropped from the table still read as one the panel writes.
    _f2b_all = sorted(p for p, _m in _priv.WRITE_TARGETS.values() if p.startswith("/etc/fail2ban/"))
    # /etc/fail2ban/jail.local is deliberately NOT in this list, and the first version of this gate
    # demanded it — which would have had uninstall delete the OPERATOR's own fail2ban config, jails
    # for services that have nothing to do with the panel included. privileged.py says so on the
    # line above the constant: "fail2ban's operator-owned jail file". The panel writes INTO it; it
    # does not own it. Only the panel-NAMED files under jail.d/ and filter.d/ are the panel's to
    # remove. The ones left in place are named here, each with its reason, so a new panel target under
    # /etc/fail2ban/ (whatever its name) is judged instead of dropping out of a name filter.
    _F2B_KEPT = {"/etc/fail2ban/jail.local": "the operator's own jail file; the panel writes into it",
                 "/etc/fail2ban/jail.d/zz-panel-sshd.local": "follows the SSH port, which uninstall leaves moved"}
    _f2b_owned = [t for t in _f2b_all if t not in _F2B_KEPT]
    check("uninstall.sh: (premise) privileged.py writes panel-named fail2ban files",
          len(_f2b_owned) >= 3, repr(_f2b_owned))
    check("uninstall.sh: (premise) ...and jail.local is not one of them — it is the operator's",
          "/etc/fail2ban/jail.local" in _f2b_all
          and "/etc/fail2ban/jail.local" not in _f2b_owned, repr(_f2b_all))
    # The words of the removal loop's `for` list, judged as a set: a substring anywhere in the file (a
    # comment included) passed, and a glob there would delete the kept SSH-port jail.
    _f2b_loop = _f2b_loop_words(_un_txt)
    _f2b_missing = sorted(set(_f2b_owned) - set(_f2b_loop))
    check("uninstall.sh: removes every fail2ban file the panel OWNS, by its own name in the removal loop",
          sorted(_f2b_loop) == sorted(_f2b_owned) and not [w for w in _f2b_loop if set(w) & set("*?[")],
          "loop: %s; not removed: %s" % (_f2b_loop, _f2b_missing))
    _f2b_outside = _f2b_lines_outside_loop(_un_txt)
    check("uninstall.sh: ...and never deletes the operator's own jail.local, nor the SSH-port jail it keeps: no "
          "code line outside the removal loop names /etc/fail2ban (a glob or a whole folder there would); "
          "each kept file is still one privileged.py writes",
          not _f2b_outside and set(_F2B_KEPT) <= set(_f2b_all), repr((_f2b_outside, sorted(_F2B_KEPT))))
    check("uninstall.sh: (control) a removal outside the loop is named, a comment line is not",
          _f2b_lines_outside_loop("for _f2b_f in /a \\\n  /b; do\n  rm -f /etc/fail2ban/jail.d/zz-panel-*.local\n"
                                  "  # rm /etc/fail2ban/jail.local\ndone\n")
          == ["rm -f /etc/fail2ban/jail.d/zz-panel-*.local"], "")
    check("uninstall.sh: (control) the list of what is left behind is no removal, and is one once it removes",
          [_f2b_lines_outside_loop("_web_parts() {\n  %s /etc/fail2ban/jail.d/lgsm-web.conf\n}\n" % c)
           for c in ("echo", "rm -f")] == [[], ["rm -f /etc/fail2ban/jail.d/lgsm-web.conf"]], "")
    check("uninstall.sh: (control) the loop reader takes a glob as a word, and leaves out a path named only in a "
          "comment inside the list",
          _f2b_loop_words("    for _f2b_f in /etc/fail2ban/jail.d/zz-panel-*.local \\\n"
                          "                  # /etc/fail2ban/jail.local\n"
                          "                  /x/y; do  # /z\n")
          == ["/etc/fail2ban/jail.d/zz-panel-*.local", "/x/y"], "")
    check("uninstall.sh: ...and reloads fail2ban so it stops watching the deleted log",
          "fail2ban-client reload" in _un_txt)

    # ── the host-SHARED pieces are only taken when they belong to this install ───────────────
    # /usr/local/lib/linuxgsm-panel, the node-tools cron and the recovery symlink are one set for
    # the whole host, and this block runs for an unprivileged uninstall too — so on a box with two
    # panels, removing the second took the first's helper and recovery command. panel.conf, inside
    # the directory being deleted, records which install owns them.
    def _su_between2(start, end):
        """_su_between, but over uninstall.sh — _su_txt is install.sh."""
        i = _un_txt.index(start)
        j = _un_txt.index(end, i)
        return _un_txt[i:j + len(end)]

    # Behavioural, not a presence check. The first version asserted that the code READ panel.conf
    # and mentioned SHARED_MINE — and a mutation that replaced the comparison with `if false`
    # passed it, because reading a file and then ignoring it looks identical from the outside.
    # To the end of the SHARED_MINE decision, not the first `fi` — that one closes the panel.conf
    # read, and slicing there left SHARED_MINE unset, which `set -u` turns into empty output.
    _shared_dec = _su_between2('SHARED_CONF="${SHARED_CONF:', "    SHARED_MINE=0\nfi\n")
    _shared_run = _shared_dec + '\necho "MINE=${SHARED_MINE}"\n'
    _shared_tmp = _tempfile.mkdtemp(prefix="sharedconf-")
    try:
        # The home scan below reads ${HOMES}, so every case here points it at a fixture rather than
        # at this machine's /home: a decision that depends on who happens to live on the box the
        # suite runs on is not a decision anything can gate.
        _homes = os.path.join(_shared_tmp, "home")

        def _home_with(*users):
            """A HOMES fixture where each named user has a per-user panel unit installed."""
            _shutil.rmtree(_homes, ignore_errors=True)
            for _u in users:
                os.makedirs(os.path.join(_homes, _u, ".config", "systemd", "user"))
                open(os.path.join(_homes, _u, ".config", "systemd", "user",
                                  "linuxgsm-panel.service"), "w").close()
            os.makedirs(_homes, exist_ok=True)
            return "PANEL_UNINSTALL_HOMES=%s\n" % _su_shlex.quote(_homes)

        _mine = os.path.join(_homes, "me", "linuxgsm-panel")
        _env_me = "PANEL_DIR=%s\n" % _su_shlex.quote(_mine)
        _sc = os.path.join(_shared_tmp, "panel.conf")
        with open(_sc, "w", encoding="utf-8") as _fh:
            _fh.write("panel_dir=/home/other/linuxgsm-panel\n")
        _r = _su_run(_shared_run, _env_me + "SHARED_CONF=%s\n" % _su_shlex.quote(_sc)
                     + _home_with())
        check("uninstall.sh: host-shared pieces are LEFT when panel.conf names another install",
              "MINE=0" in _r.stdout, repr(_r.stdout[-80:]))
        with open(_sc, "w", encoding="utf-8") as _fh:
            _fh.write("panel_dir=%s\n" % _mine)
        _r = _su_run(_shared_run, _env_me + "SHARED_CONF=%s\n" % _su_shlex.quote(_sc)
                     + _home_with("me"))
        check("uninstall.sh: ...and taken when it names this one (positive control)",
              "MINE=1" in _r.stdout, repr(_r.stdout[-80:]))
        # No panel.conf at all — an older install that never wrote one. Taking them is the old
        # behaviour and the right default; refusing would strand the leftovers this block exists for.
        _r = _su_run(_shared_run, _env_me + "SHARED_CONF=%s\n"
                     % _su_shlex.quote(os.path.join(_shared_tmp, "absent.conf"))
                     + _home_with("me"))
        check("uninstall.sh: ...and taken when no panel.conf records an owner",
              "MINE=1" in _r.stdout, repr(_r.stdout[-80:]))
        # ...and the case panel.conf CANNOT answer. install.sh rewrites it on every install and
        # every self-update, so it names whoever ran last, not whoever owns the shared tree: in the
        # ordinary ordering (alice installs, bob installs after her) it names BOB, and bob's
        # uninstall then read his own panel_dir back and took alice's helper, her recovery command
        # and the weekly cron while her panel was still running. The question has to be "is another
        # install still here?", which only a scan of the homes can answer.
        _r = _su_run(_shared_run, _env_me + "SHARED_CONF=%s\n" % _su_shlex.quote(_sc)
                     + _home_with("me", "alice"))
        check("uninstall.sh: host-shared pieces are LEFT while ANOTHER install is still on the host",
              "MINE=0" in _r.stdout,
              "panel.conf names this install, but alice's is still installed: %r"
              % _r.stdout[-120:])
        # ...and a home that is not an install does not count as one (a bare home, no unit file).
        _env_alice = _home_with("me")
        os.makedirs(os.path.join(_homes, "alice"))
        _r = _su_run(_shared_run, _env_me + "SHARED_CONF=%s\n" % _su_shlex.quote(_sc) + _env_alice)
        check("uninstall.sh: ...while a home with no panel unit is not another install (control)",
              "MINE=1" in _r.stdout, repr(_r.stdout[-120:]))

        # ── "is this home MINE?" is a question about identity, not about spelling ────────────
        # The exclusion compared ${HOMES}/* against ${PANEL_DIR} as TEXT. Those name the same
        # directory in different words on ordinary hosts — /home a symlink onto another
        # filesystem, a trailing slash on $HOME — and when they did, the only install on the box
        # matched ITSELF as OTHER_INSTALL. The decision is an OR, so panel.conf naming this
        # install could not override it: the root-owned helper tree, the weekly root
        # `npm install -g` cron and the dangling recovery symlink were all left behind, under a
        # warning naming an install that does not exist. That is the exact leftover this block
        # was added to remove.
        _env_sc_mine = "SHARED_CONF=%s\n" % _su_shlex.quote(_sc)
        with open(_sc, "w", encoding="utf-8") as _fh:
            _fh.write("panel_dir=%s\n" % _mine)
        _env_homes = _home_with("me")
        _homes_link = os.path.join(_shared_tmp, "homes-link")
        if os.path.islink(_homes_link):
            os.unlink(_homes_link)
        os.symlink(_homes, _homes_link)
        _r = _su_run(_shared_run,
                     "PANEL_DIR=%s\n" % _su_shlex.quote(
                         os.path.join(_homes_link, "me", "linuxgsm-panel"))
                     + _env_sc_mine + _env_homes)
        check("uninstall.sh: the only install on the host is not mistaken for another one",
              "MINE=1" in _r.stdout,
              "a symlinked home spells this install's own directory differently, and it is then "
              "read as a co-tenant: %r" % _r.stdout[-200:])
        _r = _su_run(_shared_run,
                     "PANEL_DIR=%s\n" % _su_shlex.quote(
                         os.path.join(_homes, "me") + "//linuxgsm-panel")
                     + _env_sc_mine + _env_homes)
        check("uninstall.sh: ...nor is it when $HOME carried a trailing slash",
              "MINE=1" in _r.stdout, repr(_r.stdout[-200:]))
        # ...and resolving paths did not turn the co-tenant case into a false negative: alice is
        # still another install when she is reached through the symlinked spelling too.
        _r = _su_run(_shared_run,
                     "PANEL_DIR=%s\n" % _su_shlex.quote(
                         os.path.join(_homes_link, "me", "linuxgsm-panel"))
                     + _env_sc_mine + _home_with("me", "alice"))
        check("uninstall.sh: ...while alice's install is still another install (control)",
              "MINE=0" in _r.stdout, repr(_r.stdout[-200:]))

        # ── the homes root this scans is a NAMESPACED knob ───────────────────────────────────
        # It was a bare `HOMES`, a name any shell may already carry for something else, and it
        # decides both whether the host-wide files are deleted and (through the case guard beside
        # the userdel) what a root `rm -rf` is allowed to touch. recover.sh namespaces the same
        # knob as PANEL_RECOVER_HOMES for exactly this reason. Both are exported here: only the
        # namespaced one may steer the scan.
        _other_homes = os.path.join(_shared_tmp, "inherited")
        os.makedirs(os.path.join(_other_homes, "alice", ".config", "systemd", "user"),
                    exist_ok=True)
        open(os.path.join(_other_homes, "alice", ".config", "systemd", "user",
                          "linuxgsm-panel.service"), "w").close()
        _r = _su_run(_shared_run, _env_me + _env_sc_mine + _home_with("me")
                     + "HOMES=%s\n" % _su_shlex.quote(_other_homes))
        check("uninstall.sh: an inherited bare $HOMES does not steer the home scan",
              "MINE=1" in _r.stdout,
              "a generic environment variable decided whether host-wide files are removed: %r"
              % _r.stdout[-200:])
        _r = _su_run(_shared_run, _env_me + _env_sc_mine
                     + "PANEL_UNINSTALL_HOMES=%s\n" % _su_shlex.quote(_other_homes))
        check("uninstall.sh: ...and the namespaced one does (positive control)",
              "MINE=0" in _r.stdout, repr(_r.stdout[-200:]))
    finally:
        _shutil.rmtree(_shared_tmp, ignore_errors=True)
    check("uninstall.sh: ...and says so when another install owns them",
          "belong to another install" in _un_txt)

    # ── gamedig's two links go with the tree they point into — and only those ──────────────────
    # install-gamedig.sh links /usr/local/bin/gamedig and /usr/bin/gamedig into the tree under
    # /usr/local/lib/linuxgsm-panel/gamedig, which the helper-directory `rm -rf` takes; left, they
    # would dangle. But /usr/bin/gamedig is also where NodeSource's npm puts a global gamedig, and
    # an operator may have their own: only a link whose TEXT points into the panel's directory is
    # the panel's. Driven on fixture links (readlink reads the text, so a target need not exist).
    _gl_fn = _su_between2("_gamedig_link_ours() {", "\n}\n")
    _gl_tmp = _tempfile.mkdtemp(prefix="gamedig-links-")
    try:
        _gl_cases = {
            "ours": ("link", "/usr/local/lib/linuxgsm-panel/gamedig/current/node_modules/.bin/gamedig"),
            "npm": ("link", "../lib/node_modules/gamedig/bin/gamedig.js"),
            "lookalike": ("link", "/usr/local/lib/linuxgsm-panel/gamedig-old/current/gamedig"),
            "sibling": ("link", "/usr/local/lib/linuxgsm-panel/panel-helper"),
            "file": ("file", ""),
        }
        for _k, (_kind, _t) in _gl_cases.items():
            _p = os.path.join(_gl_tmp, _k)
            if _kind == "link":
                os.symlink(_t, _p)
            else:
                open(_p, "w").close()
        _gl_probe = _gl_fn + "".join(
            '\n_gamedig_link_ours %s && echo "%s=OURS" || echo "%s=NOT"'
            % (_su_shlex.quote(os.path.join(_gl_tmp, _k)), _k, _k) for _k in _gl_cases)
        _r = _su_run(_gl_probe, "")
        check("uninstall.sh: only a link INTO the panel's gamedig directory counts as the panel's",
              all(("%s=%s" % (_k, "OURS" if _k == "ours" else "NOT")) in _r.stdout
                  for _k in _gl_cases), repr(_r.stdout))
    finally:
        _shutil.rmtree(_gl_tmp, ignore_errors=True)
    _gl_loop = "for _gd_link in /usr/local/bin/gamedig /usr/bin/gamedig; do"
    _gl_at = _un_txt.find(_gl_loop)
    # The branch that runs only when the host-shared pieces are this install's (SHARED_MINE).
    _gl_elif = _un_txt.find("\nelif [[ -d /usr/local/lib/linuxgsm-panel ]]")
    # ...and they are the links the script makes: its LINK_DIRS, each + /gamedig.
    _gl_script = open(os.path.join(_root, "tools", "gamedig", "install-gamedig.sh"),
                      encoding="utf-8").read()
    _gl_dirs = re.search(r"^LINK_DIRS=\(([^)]*)\)$", _gl_script, re.M)
    _gl_script_links = [_d + "/gamedig" for _d in (_gl_dirs.group(1).split() if _gl_dirs else [])]
    _gl_un_links = _gl_loop.split(" in ")[1].split(";")[0].split()
    _gl_blk = _un_txt[_gl_at:_un_txt.find("\n    done\n", _gl_at)] if _gl_at >= 0 else ""
    check("uninstall.sh: removes both links, each only when _gamedig_link_ours, and only on the "
          "branch that owns the shared pieces",
          0 < _gl_elif < _gl_at < _un_txt.find("\nfi\n", _gl_elif)
          and 'if _gamedig_link_ours "${_gd_link}"; then' in _gl_blk
          and '${U_SUDO} rm -f "${_gd_link}"' in _gl_blk
          and _gl_script_links == _gl_un_links == ["/usr/local/bin/gamedig", "/usr/bin/gamedig"],
          repr((_gl_at, _gl_script_links, _gl_un_links)))
    # ...and the links alone are enough to REACH that branch: its `elif` is the whole gate, and a
    # host whose helper directory, cron and recovery link are already gone would otherwise keep two
    # links into a directory that no longer exists. Read off the condition itself, up to its `then`.
    _gl_cond = (_un_txt[_gl_elif:_un_txt.find("; then\n", _gl_elif)] if _gl_elif >= 0 else "")
    check("uninstall.sh: ...and either gamedig link alone is enough to enter that branch",
          all(re.search(r"\|\|\s*_gamedig_link_ours %s(?:\s|$)" % re.escape(_l), _gl_cond)
              for _l in ("/usr/local/bin/gamedig", "/usr/bin/gamedig")), repr(_gl_cond))

    # ── the firewall rule the INSTALLER opened has to come off on the path it opened it ───────
    # The ufw removal lived inside `if [ "${MODE}" = "system" ]`, so a per-user uninstall never
    # closed the port — it printed "If you opened a firewall port for the panel…" instead, which
    # the operator did not: install.sh runs `${SUDO} ufw allow "${PORT}/tcp"` at column 0, after
    # its root/user split, so the installer opens it on the per-user path too. The port stayed
    # open on a host with no panel behind it.
    #
    # Run the region rather than reading it: "outside the MODE branch" is a property of where the
    # code sits, and the only honest way to ask is to run it as a per-user uninstall and see
    # whether ufw is called. The shims trace to a file because every call in here is redirected to
    # /dev/null — asserting on stdout would assert on nothing.
    # The slice starts at the U_SUDO computation, NOT at the firewall comment four lines below it.
    # Starting below it meant the test environment handed in `U_SUDO=sudo`, so nothing here asked
    # whether the code still computes it above the first command that needs it — and it has to:
    # move that assignment back down beside the /usr/local removals, as it was, and a per-user
    # uninstall dies on `set -u` at the ufw line. min() rather than a bare .index() so that a
    # version which DID move it fails this check by name instead of raising ValueError out of the
    # extraction and taking the rest of the file's checks with it.
    _usudo_i = _un_txt.index('U_SUDO=""')
    _fw_i = _un_txt.index("# ── Undo ONLY the panel's own firewall rule")
    check("uninstall.sh: ${U_SUDO} is computed above the first root-owned removal, not beside it",
          _usudo_i < _fw_i,
          "the ufw delete runs %d bytes BEFORE U_SUDO exists" % (_usudo_i - _fw_i))
    _fw_region = _un_txt[min(_usudo_i, _fw_i):
                         _un_txt.index("\n# ── Remove the panel files", _fw_i)]
    # Two places now have to be able to be the first sudo on the path, so the explanation is a
    # function with a once-guard rather than a line. Run it twice and count.
    _note_fn = _su_between2("_SUDO_NOTE_SHOWN=0", "\n}\n")
    _note_shim = 'info() { echo "INFO $*"; }\n'
    _r = _su_run(_note_fn + "\nsudo_note\nsudo_note\n", "U_SUDO=sudo\n", extra=_note_shim)
    check("uninstall.sh: the sudo explanation is printed once, not once per removal",
          _r.stdout.count("INFO ") == 1, repr(_r.stdout))
    _r = _su_run(_note_fn + "\nsudo_note\n", "U_SUDO=\n", extra=_note_shim)
    check("uninstall.sh: ...and not at all when there is no sudo to explain (control)",
          "INFO" not in _r.stdout, repr(_r.stdout))
    _fw_tmp = _tempfile.mkdtemp(prefix="uninst-fw-")
    try:
        _trace = os.path.join(_fw_tmp, "trace")
        # `id` is shimmed and U_SUDO is NOT supplied: the region derives it from the uid, which is
        # the thing under test. info() goes to the trace as well as to stdout because every
        # privileged call in here is redirected to /dev/null — the trace is the only stream where
        # the ORDER of "here is why I need sudo" against "sudo …" can be read back.
        # A fake ufw that keeps STATE: `show added` lists the rules in a file and `delete allow`
        # removes one, exiting 0 either way as the real one does — so a delete of a rule that was
        # never there cannot pass for a removal.
        _ufw_state = os.path.join(_fw_tmp, "ufw-added")
        _fw_shims = ('ok() { echo "OK $*"; }\n'
                     'warn() { echo "WARN $*"; }\n'
                     'id() { echo "${FAKE_UID}"; }\n'
                     'info() { echo "INFO $*"; echo "INFO $*" >> "${TRACE}"; }\n'
                     '_fakeufw() { case "$1 $2" in\n'
                     '  "show added") echo "Added user rules:"; cat "${UFW_STATE}" 2>/dev/null ;;\n'
                     '  "delete allow"|"delete limit") grep -vxF "ufw $2 $3" "${UFW_STATE}" > "${UFW_STATE}.n";'
                     ' mv -f "${UFW_STATE}.n" "${UFW_STATE}" ;;\n'
                     '  esac; return 0; }\n'
                     'ufw() { echo "UFW $*" >> "${TRACE}"; _fakeufw "$@"; }\n'
                     'sudo() { echo "SUDO $*" >> "${TRACE}";'
                     ' if [ "$1" = ufw ]; then shift; _fakeufw "$@";'
                     ' elif [ "$1" = timeout ]; then "$@"; fi; }\n')
        # tailscale is a PROGRAM on PATH, not a shell function: the teardown runs it under
        # `timeout`, which execs from PATH, so a function shim would be bypassed and the host's
        # REAL tailscale run instead. It is tests/unit/fake_tailscale.py (the stateful CLI part32
        # describes), seeded per run, and it writes "TS <args>" to the trace like the old shim.
        _fw_bin = os.path.join(_fw_tmp, "bin")
        os.makedirs(_fw_bin)
        _fw_ts_state = os.path.join(_fw_tmp, "ts-state.json")
        with open(os.path.join(_fw_bin, "tailscale"), "w", encoding="utf-8") as _fh:
            _fh.write('#!/bin/sh\necho "TS $*" >> "${TRACE}"\nexec %s %s "$@"\n'
                      % (_su_shlex.quote(sys.executable),
                         _su_shlex.quote(os.path.join(_root, "tests", "unit", "fake_tailscale.py"))))
        # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions -- 0o700: an owner-only stand-in program this part runs
        os.chmod(os.path.join(_fw_bin, "tailscale"), 0o700)

        def _fw_run(env, rules=("ufw allow 5000/tcp",), serve=None):
            open(_trace, "w").close()
            with open(_ufw_state, "w", encoding="utf-8") as _fh:
                _fh.write("".join(r + "\n" for r in rules))
            with open(_fw_ts_state, "w", encoding="utf-8") as _fh:
                json.dump({"web": serve or {}}, _fh)
            _out = _su_run(_fw_region, "export TRACE=%s FAKE_TS_STATE=%s PATH=%s:\"$PATH\"\n"
                           "UFW_STATE=%s\n"
                           % (_su_shlex.quote(_trace), _su_shlex.quote(_fw_ts_state),
                              _su_shlex.quote(_fw_bin), _su_shlex.quote(_ufw_state)) + env,
                           extra=_fw_shims)
            return _out, open(_trace, encoding="utf-8").read()

        def _fw_serve_left():
            with open(_fw_ts_state, encoding="utf-8") as _fh:
                return json.load(_fh).get("web", {})

        _r, _tr = _fw_run('MODE=user\nFAKE_UID=1000\nPANEL_PORT=5000\n'
                          'TS_DONE=0\nTS_CONF_UNREAD=0\nTS_MOUNT=/\n')
        check("uninstall.sh: a PER-USER uninstall closes the port its installer opened",
              "SUDO ufw delete allow 5000/tcp" in _tr,
              "nothing deleted the rule on the user path: %r / %r" % (_tr, _r.stdout[-120:]))
        check("uninstall.sh: ...and says so, rather than asking the operator to do it",
              "OK Removed the panel's UFW rule for port 5000" in _r.stdout,
              repr(_r.stdout[-160:]))
        check("uninstall.sh: ...and no longer blames the operator for a port they never opened",
              "If you opened a firewall port" not in _un_txt)
        # `ufw delete` exits 0 for a rule that does not exist, so its exit code said "removed" on
        # every host. A host that never had the rule must not be told it was removed.
        _rnr, _trnr = _fw_run('MODE=user\nFAKE_UID=1000\nPANEL_PORT=5000\n'
                              'TS_DONE=0\nTS_CONF_UNREAD=0\nTS_MOUNT=/\n', rules=())
        check("uninstall.sh: ...and a host that never had the rule is not told it was removed",
              "Removed the panel's UFW rule" not in _rnr.stdout
              and "No UFW rule for port 5000 was found" in _rnr.stdout, repr(_rnr.stdout[-200:]))
        # The panel's firewall page can rate-limit the panel's own port, and `ufw limit` rewrites the
        # installer's allow in place: the rule left is a LIMIT, which was neither counted nor deleted.
        _rlim, _trlim = _fw_run('MODE=user\nFAKE_UID=1000\nPANEL_PORT=5000\n'
                                'TS_DONE=0\nTS_CONF_UNREAD=0\nTS_MOUNT=/\n', rules=("ufw limit 5000/tcp",))
        with open(_ufw_state, encoding="utf-8") as _fh:
            _lim_left = _fh.read()
        check("uninstall.sh: a rate-limited panel port (a LIMIT, not an ALLOW) is removed too, and said so",
              "OK Removed the panel's UFW rule for port 5000" in _rlim.stdout and "limit" not in _lim_left,
              repr((_rlim.stdout[-200:], _lim_left)))

        # ── not knowing the port is not the same as there being no rule ────────────────────────
        # PANEL_PORT is blanked whenever data/config.json cannot be read or parsed, and the guard
        # below it is `[ -n "${PANEL_PORT}" ]` — so that case skipped the whole block in SILENCE,
        # leaving the rule the installer opened on a host with no panel behind it and saying
        # nothing. The Tailscale teardown two blocks down already hedges out loud about the very
        # same unreadable file. An empty read is not a measurement.
        # Own names: the sudo-ordering check below reads the _r/_tr from the run ABOVE, and
        # reusing them here made it assert against this run's trace instead. (It failed loudly
        # rather than passing wrongly, which is the only reason it was cheap to find.)
        _rnp, _trnp = _fw_run('MODE=user\nFAKE_UID=1000\nPANEL_PORT=\n'
                              'TS_DONE=0\nTS_CONF_UNREAD=0\nTS_MOUNT=/\n')
        check("uninstall.sh: a port it could not read is reported, not silently left open",
              "Could not read the panel's port" in _rnp.stdout,
              "said nothing about the rule it is leaving behind: %r" % (_rnp.stdout[-200:],))
        check("uninstall.sh: ...and it does not guess a port to delete instead",
              "ufw delete" not in _trnp,
              "deleted a rule for a port it never read: %r" % (_trnp,))

        # ── the account being ALREADY GONE must not end the uninstall ──────────────────────────
        # `PANEL_HOME="$(getent passwd ... | cut -d: -f6)"` runs under this file's own
        # `set -euo pipefail`. getent exits 2 when the account does not exist, pipefail carries
        # that out of the pipeline, and the assignment's status is the substitution's — so the
        # WHOLE uninstaller stopped there, printing nothing at all. Measured: exit 2, before the
        # next line. And a missing account is not an error here, it is the ordinary state when
        # someone re-runs this after a partial uninstall — precisely when they need it to work.
        #
        # The real line is lifted out of the file, not retyped, so a future edit is covered.
        _ge_m = re.findall(r'^\s*(PANEL_HOME="\$\(getent passwd[^\n]*)$', _un_txt, re.M)
        check("uninstall.sh: the service account's home is read by exactly one line",
              len(_ge_m) == 1, "found %d candidates: %r" % (len(_ge_m), _ge_m))
        if len(_ge_m) == 1:
            _ge = _sh_sub.run(
                ["bash", "-c", "set -euo pipefail\nPANEL_USER=no-such-account-for-a-test\n"
                               + _ge_m[0].strip() + "\nprintf 'REACHED:%s\\n' \"${PANEL_HOME}\""],
                capture_output=True, text=True)
            check("uninstall.sh: an account that is already gone does not abort the uninstall",
                  _ge.returncode == 0 and _ge.stdout.startswith("REACHED:"),
                  "rc=%d out=%r err=%r" % (_ge.returncode, _ge.stdout, _ge.stderr[-160:]))
            check("uninstall.sh: ...and reads back empty, so the default home path is used",
                  _ge.stdout.strip() == "REACHED:", repr(_ge.stdout))
            # Positive control: a real account still yields its real home, so the line was not
            # simply neutered into always answering nothing.
            _ge_ok = _sh_sub.run(
                ["bash", "-c", "set -euo pipefail\nPANEL_USER=root\n" + _ge_m[0].strip()
                               + "\nprintf 'REACHED:%s\\n' \"${PANEL_HOME}\""],
                capture_output=True, text=True)
            check("uninstall.sh: ...while an account that EXISTS still reports its home",
                  _ge_ok.returncode == 0 and _ge_ok.stdout.strip() not in ("REACHED:", ""),
                  "rc=%d out=%r" % (_ge_ok.returncode, _ge_ok.stdout))
        # ...and the operator is told WHY sudo is about to be asked for before it is asked for.
        # The explanation used to live beside the /usr/local removals further down, which stopped
        # being the first sudo on this path the moment the firewall rule moved out of the
        # system-only branch: a per-user uninstall reached a password prompt with nothing yet
        # printed to say what it was for. Both streams are in the trace, so this reads the order.
        # Both .index() calls are guarded. The `in` test short-circuits the first, but NOT the
        # second: with the note printed and no sudo reached — a real state on a host with nothing
        # left to remove — `_tr.index("SUDO ")` raised ValueError, and these parts are imported by
        # tests/unit_test.py at module scope, so that killed the ENTIRE unit suite at import
        # instead of failing this one check. A suite that dies reports nothing about the other
        # 2800 checks; an assertion must fail, not explode.
        _sudo_at = _tr.find("SUDO ")
        _note_at = _tr.find("INFO Some pieces live outside")
        check("uninstall.sh: a per-user uninstall says why it needs sudo BEFORE it asks",
              _note_at >= 0 and (_sudo_at < 0 or _note_at < _sudo_at),
              "sudo ran with no explanation printed first: %r" % _tr)
        # The root path still behaves exactly as it did (positive control), and a host with no
        # recorded port still touches nothing.
        _r, _tr = _fw_run('MODE=system\nFAKE_UID=0\nPANEL_PORT=5000\n'
                          'TS_DONE=0\nTS_CONF_UNREAD=0\nTS_MOUNT=/\n')
        check("uninstall.sh: ...while a root uninstall still deletes it directly (positive control)",
              "UFW delete allow 5000/tcp" in _tr, repr(_tr))
        check("uninstall.sh: ...and is not told it needs a sudo it does not need (control)",
              "INFO Some pieces live outside" not in _tr, repr(_tr))
        _r, _tr = _fw_run('MODE=user\nFAKE_UID=1000\nPANEL_PORT=\n'
                          'TS_DONE=0\nTS_CONF_UNREAD=0\nTS_MOUNT=/\n')
        check("uninstall.sh: ...and an install with no recorded port touches no firewall rule",
              "ufw" not in _tr.lower(), repr(_tr))

        # ── and the Tailscale teardown removes the panel's mapping, not the host's whole config ──
        # `tailscale serve reset` is "clear the entire serve/funnel config": it took every OTHER
        # mapping on the node with it — a /grafana mount, a funnel for a stats page — unlisted,
        # unlogged and unrecoverable, since serve config is not versioned. It then printed "it was
        # pointing at the panel", which nothing here had established. It then ran
        # `serve --bg --remove <mount>`, which no Tailscale accepts (exit 2): the fake CLI refuses
        # it the same way, so only the CLI's real removal grammar can pass these.
        _r, _tr = _fw_run('MODE=system\nFAKE_UID=0\nPANEL_PORT=5000\n'
                          'TS_DONE=1\nTS_CONF_UNREAD=0\nTS_MOUNT=/lgsm-panel\n', rules=(),
                          serve={"443": {"/lgsm-panel": "http://127.0.0.1:5000",
                                         "/grafana": "http://127.0.0.1:3000"}})
        check("uninstall.sh: the Tailscale teardown removes only the panel's own mount",
              "TS serve --https=443 --set-path=/lgsm-panel off" in _tr and "reset" not in _tr
              and _fw_serve_left() == {"443": {"/grafana": "http://127.0.0.1:3000"}},
              "this wipes every Serve/Funnel mapping on the host: %r %r" % (_tr, _fw_serve_left()))
        check("uninstall.sh: ...and names the mount it removed",
              "at /lgsm-panel" in _r.stdout, repr(_r.stdout[-160:]))
        # ...and a panel that never set Serve up is still left alone (positive control).
        _r, _tr = _fw_run('MODE=system\nFAKE_UID=0\nPANEL_PORT=\n'
                          'TS_DONE=0\nTS_CONF_UNREAD=0\nTS_MOUNT=/lgsm-panel\n')
        check("uninstall.sh: ...and a host that never published the panel is untouched (control)",
              _tr == "", repr(_tr))

        # ── the Serve mapping a PER-USER panel published comes down too ──────────────────────
        # The teardown was gated on `[ "${MODE}" = "system" ]`, four lines below the block that
        # had just been moved OUT of that same gate for the same reason. Nothing about
        # tailscale_setup_done is system-only: the running panel writes it whenever
        # setup_tailscale_serve() succeeds (routes/tailscale.py, route_helpers.py), with no
        # install-mode split anywhere in that path. So a per-user panel left its Serve mapping
        # published on the tailnet, pointing at a backend that no longer exists.
        _r, _tr = _fw_run('MODE=user\nFAKE_UID=1000\nPANEL_PORT=5000\n'
                          'TS_DONE=1\nTS_CONF_UNREAD=0\nTS_MOUNT=/lgsm-panel\n', rules=(),
                          serve={"443": {"/lgsm-panel": "http://127.0.0.1:5000"}})
        # Under sudo: the panel's account is no longer the Tailscale operator, so as itself the
        # `off` is refused (Access denied) and the mapping stayed.
        check("uninstall.sh: a PER-USER panel's Tailscale Serve mapping is removed too, under sudo",
              "SUDO timeout 15 tailscale serve --https=443 --set-path=/lgsm-panel off" in _tr
              and "TS serve --https=443 --set-path=/lgsm-panel off" in _tr and _fw_serve_left() == {},
              "the mapping stays on the tailnet pointing at a dead backend: %r" % _tr)

        # ── a config that could not be read is never guessed at ──────────────────────────────
        # The config read used to substitute "/" for a mount it could not validate — and "/" is a
        # real mount, the one most likely to belong to something ELSE on this node, so an
        # unreadable or malformed config.json ended in a removal at `/`. The teardown now picks
        # routes by the panel's PORT, and an unreadable config.json blanks that too: nothing may
        # be removed on it, and the operator is told where to look.
        _r, _tr = _fw_run('MODE=system\nFAKE_UID=0\nPANEL_PORT=\n'
                          'TS_DONE=1\nTS_CONF_UNREAD=1\nTS_MOUNT=\n',
                          serve={"443": {"/": "http://127.0.0.1:5000"}})
        check("uninstall.sh: an unreadable mount removes NOTHING, least of all the root mount",
              "TS " not in _tr,
              "removed a mount this script had to guess at: %r" % _tr)
        check("uninstall.sh: ...and the operator is told where to look instead",
              "tailscale serve status" in _r.stdout
              and "Leaving this node's Tailscale Serve config alone" in _r.stdout,
              repr(_r.stdout[-320:]))
        # ...but a "/" route to the panel's port is the panel's own, and still comes off:
        # config.py defaults tailscale_mount to "/", so refusing it wholesale would strand the
        # mapping of every panel that took the default (positive control).
        _r, _tr = _fw_run('MODE=system\nFAKE_UID=0\nPANEL_PORT=5000\n'
                          'TS_DONE=1\nTS_CONF_UNREAD=0\nTS_MOUNT=/\n', rules=(),
                          serve={"443": {"/": "http://127.0.0.1:5000"}})
        check("uninstall.sh: ...while a recorded \"/\" is the panel's own mount and is removed",
              "TS serve --https=443 --set-path=/ off\n" in _tr and _fw_serve_left() == {},
              repr(_tr))
    finally:
        _shutil.rmtree(_fw_tmp, ignore_errors=True)

    # ...and the mount it removes is the one the panel recorded, read before its config is deleted.
    _ts_read = (_su_between2('PANEL_PORT=""; TS_DONE=0', "\nfi\n")
                + '\necho "M=[${TS_MOUNT}] UNREAD=${TS_CONF_UNREAD}"\n')
    _ts_tmp = _tempfile.mkdtemp(prefix="uninst-ts-")
    try:
        os.makedirs(os.path.join(_ts_tmp, "data"))

        def _ts_mount_read(value, raw=None):
            """Read TS_MOUNT back out of a fixture config.json. `raw` writes the file verbatim."""
            with open(os.path.join(_ts_tmp, "data", "config.json"), "w", encoding="utf-8") as _fh:
                if raw is None:
                    json.dump({"port": 5000, "tailscale_mount": value}, _fh)
                else:
                    _fh.write(raw)
            return _su_run(_ts_read, "PANEL_DIR=%s\n" % _su_shlex.quote(_ts_tmp)).stdout

        check("uninstall.sh: the Tailscale mount comes from the panel's own config",
              "M=[/lgsm-panel]" in _ts_mount_read("/lgsm-panel"),
              repr(_ts_mount_read("/lgsm-panel")))
        check("uninstall.sh: ...defaulting to / for a panel that recorded nothing else (control)",
              "M=[/] UNREAD=0" in _ts_mount_read("/"), repr(_ts_mount_read("/")))
        # A mount beginning with "-" is an OPTION to `tailscale`, not a path, and this script runs
        # as root. Rejected the same way privileged.py's _ts_mount rejects it — and rejected means
        # EMPTY, not "/". Substituting "/" turned a value this script could not validate into the
        # removal of the mount most likely to belong to something else on the node; the panel's own
        # teardown answers the same input by refusing to call the CLI at all.
        check("uninstall.sh: ...and a mount that is not a mount point never reaches the CLI",
              "M=[] UNREAD=1" in _ts_mount_read("--set-path=/pwn"),
              repr(_ts_mount_read("--set-path=/pwn")))
        # ...and the same for a config.json that will not parse at all. The Serve flag is read out
        # of that same file by a `grep -q` on its TEXT, which still matches — so this case reached
        # the CLI too, with a mount nothing had read.
        check("uninstall.sh: ...nor does one read out of a config.json that will not parse",
              "M=[] UNREAD=1"
              in _ts_mount_read(None, raw='oops not json "tailscale_setup_done": true\n'),
              repr(_ts_mount_read(None, raw='oops not json "tailscale_setup_done": true\n')))
    finally:
        _shutil.rmtree(_ts_tmp, ignore_errors=True)

    # ── "Removed the dedicated panel user" must mean the SSH key went with it ────────────────
    # `rm -rf "${PANEL_DIR}"` only clears <home>/linuxgsm-panel. The key that authenticates to
    # every remote host this panel managed lives OUTSIDE it, at <home>/.ssh/id_rsa (ssh_manager's
    # default), and it is root-capable there — the remote grant is `sudo bash -c`. The teardown ran
    # `userdel -r … || userdel …`, and that fallback is userdel WITHOUT -r, which by definition
    # leaves the home; `userdel -r` itself exits 12 when it cannot remove the home, having already
    # deleted the account. Both cases asked only whether the ACCOUNT was gone, so the key survived
    # an uninstall that reported itself complete.
    _ud_block = _su_between2('    if [[ "${PANEL_USER}" = "${SERVICE_USER}" ]]', "        fi\n    fi\n")
    _ud_tmp = _tempfile.mkdtemp(prefix="uninst-user-")
    try:
        _ud_homes = os.path.join(_ud_tmp, "home")

        def _ud_run(userdel_body, home="lgsmpanel"):
            """Run the teardown against a fixture home, with the account state the shims decide."""
            _shutil.rmtree(_ud_homes, ignore_errors=True)
            _ph = os.path.join(_ud_homes, "lgsmpanel")
            os.makedirs(os.path.join(_ph, ".ssh"))
            with open(os.path.join(_ph, ".ssh", "id_rsa"), "w", encoding="utf-8") as _fh:
                _fh.write("PRIVATE KEY\n")
            # home="" stands for a passwd field that is the homes ROOT — the shape the rm -rf
            # guard has to refuse.
            _passwd_home = os.path.join(_ud_homes, home) if home else _ud_homes
            _shim = ('ok() { echo "OK $*"; }\n'
                     'loginctl() { :; }\n'
                     '_gone=0\n'
                     'getent() { echo "lgsmpanel:x:998:998::${PH}:/bin/bash"; }\n'
                     'id() { if [ "${_gone}" = 1 ]; then return 1; fi; return 0; }\n'
                     'userdel() { %s }\n' % userdel_body)
            _out = _su_run(_ud_block,
                           "PANEL_USER=lgsmpanel\nSERVICE_USER=lgsmpanel\n"
                           "HOMES=%s\nPH=%s\n" % (_su_shlex.quote(_ud_homes),
                                                  _su_shlex.quote(_passwd_home)),
                           extra=_shim)
            return _out, _ph

        # (a) userdel -r fails (rc 12 — "can't remove home directory"); the fallback deletes the
        #     account and leaves the home. This is the defect: the account is gone, so the old
        #     branch printed the success line over a surviving id_rsa.
        _r, _ph = _ud_run('if [ "${1:-}" = "-r" ]; then return 12; fi; _gone=1; return 0;')
        check("uninstall.sh: the panel user's home goes with the account, not just the account",
              not os.path.exists(os.path.join(_ph, ".ssh", "id_rsa")),
              "the SSH key that reaches every managed remote survived the uninstall: %r"
              % _r.stdout[-200:])
        check("uninstall.sh: ...and only then is the user reported as removed",
              "OK Removed the dedicated panel user" in _r.stdout, repr(_r.stdout[-200:]))
        # (b) userdel -r does its own job (positive control): nothing left to clean up, same line.
        _r, _ph = _ud_run('_gone=1; rm -rf "${PH}"; return 0;')
        check("uninstall.sh: ...and a userdel -r that worked still reports success (control)",
              "OK Removed the dedicated panel user" in _r.stdout and not os.path.isdir(_ph),
              repr(_r.stdout[-200:]))
        # (c) both attempts fail: the account is still live, so its home is NOT ours to delete —
        #     and the operator is told, rather than shown a success line.
        _r, _ph = _ud_run("return 1;")
        check("uninstall.sh: ...but a panel user that survived keeps its home (control)",
              os.path.exists(os.path.join(_ph, ".ssh", "id_rsa"))
              and "WARN Could not remove the panel user" in _r.stdout,
              repr(_r.stdout[-200:]))
        # (d) a home that is not a plain <homes>/<name> is never handed to rm -rf — here the homes
        #     root itself, which is what a passwd field of "/home" would resolve to. It is reported
        #     instead, because "left on disk" is the truth in that case too.
        _r, _ph = _ud_run('_gone=1; return 0;', home="")
        check("uninstall.sh: ...and a home outside <homes>/<name> is reported, never rm -rf'd",
              os.path.isdir(_ud_homes) and "WARN Removed the panel user" in _r.stdout,
              repr(_r.stdout[-200:]))
    finally:
        _shutil.rmtree(_ud_tmp, ignore_errors=True)

    # ── recover.sh must not pair a directory with another install's service user ─────────────
    _rec_txt = open(os.path.join(_root, "panel", "install", "recover.sh"), encoding="utf-8").read()
    _rec_fallback = _rec_txt[_rec_txt.index('for d in "/home/lgsmpanel/linuxgsm-panel"'):]
    _rec_fallback = _rec_fallback[:_rec_fallback.index("done\n")]
    check("recover.sh: choosing a different panel dir clears the discarded install's service user",
          'SVC_USER=""' in _rec_fallback,
          "the stale user short-circuits the stat that derives it from the chosen directory")

    # ...and prove it by RUNNING the function both ways, rather than trusting the source text.
    _su_recov = _su_between("install_recovery_command() {", "\n}\n") + "\ninstall_recovery_command\n"
    _su_rshim = ("id() { echo 0; }\n"
                 "install() { echo \"INSTALL $*\"; }\n"
                 "ln() { echo \"LN $*\"; }\n"
                 "rm() { :; }\n"
                 "_prepare_root_source() { :; }\n"
                 "stage_root_source() { echo /tmp/staged-recover.sh; }\n")
    _r_untrusted = _su_run(_su_recov, "HELPER_DIR=/usr/local/lib/lgsmp\n"
                           + _su_env + "ORIGIN_TRUSTED=0\n", extra=_su_rshim)
    check("install.sh: an untrusted origin installs NO root-owned recover.sh",
          "INSTALL" not in _r_untrusted.stdout,
          repr(_r_untrusted.stdout[:200]))
    check("install.sh: ...and does not repoint the recovery symlink either",
          "LN" not in _r_untrusted.stdout, repr(_r_untrusted.stdout[:200]))
    check("install.sh: ...and says so, rather than failing silently",
          "WARN" in _r_untrusted.stdout, repr(_r_untrusted.stdout[:200]))
    # positive control: with a trusted origin it still does its job, so the checks above are
    # measuring the gate and not a function that no longer works.
    _r_trusted = _su_run(_su_recov, "HELPER_DIR=/usr/local/lib/lgsmp\n"
                         + _su_env + "ORIGIN_TRUSTED=1\n", extra=_su_rshim)
    check("install.sh: a trusted origin still installs the root-owned recover.sh",
          "INSTALL -o root -g root -m 0755" in _r_trusted.stdout
          and "LN -sf /usr/local/lib/lgsmp/recover.sh" in _r_trusted.stdout,
          repr(_r_trusted.stdout[:300]))

    # ...and when NO fresh copy can be staged, ROOT must still never aim the command into the
    # checkout. It fell back to `ln -sf ${PANEL_DIR}/recover.sh` whenever staging failed, and root's
    # own-clone staging refuses a tarball, a --src tree, a local commit and an offline host — all
    # legitimate root installs — so `sudo linuxgsm-panel-recover` ran a panel-writable file as root,
    # and on an update it REPOINTED a link that had been aimed at the root-owned copy.
    _su_ppanel = os.path.join(_su_sb, "panel")
    open(os.path.join(_su_ppanel, "recover.sh"), "w").close()
    _su_rlib = os.path.join(_su_sb, "rootlib")

    def _su_recfail(uid, helper_dir, owner="root", link_to="/elsewhere"):
        shim = ("id() { echo %s; }\n" % uid
                + "sudo() { \"$@\"; }\n"
                  "install() { echo \"INSTALL $*\"; }\n"
                  "ln() { echo \"LN $*\"; }\n"
                  "rm() { echo \"RM $*\"; }\n"
                  "stat() { echo %s; }\n" % owner
                + "readlink() { echo %s; }\n" % _su_shlex.quote(link_to)
                + "_prepare_root_source() { :; }\n"
                  "stage_root_source() { return 1; }\n")
        return _su_run(_su_recov, "HELPER_DIR=%s\n" % _su_shlex.quote(helper_dir)
                       + _su_env + "ORIGIN_TRUSTED=1\n", extra=shim).stdout

    _r = _su_recfail(0, "/usr/local/lib/lgsmp")
    check("install.sh: as root, a failed staging never links the recovery command into the checkout",
          "LN " not in _r and "WARN" in _r, repr(_r[:400]))
    _r = _su_recfail(0, "/usr/local/lib/lgsmp", link_to=os.path.join(_su_ppanel, "recover.sh"))
    check("install.sh: ...and unlinks one an older installer aimed at the checkout",
          "RM -f /usr/local/bin/linuxgsm-panel-recover" in _r and "LN " not in _r, repr(_r[:400]))
    _r = _su_recfail(0, "/usr/local/lib/lgsmp")
    check("install.sh: ...but leaves a link that points anywhere else alone (control)",
          "RM -f /usr/local/bin/linuxgsm-panel-recover" not in _r, repr(_r[:400]))
    open(os.path.join(_su_rlib, "recover.sh"), "w").close()
    _r = _su_recfail(0, _su_rlib)
    check("install.sh: ...it keeps a root-owned copy already in place (stale, but not panel-writable)",
          "LN -sf %s" % os.path.join(_su_rlib, "recover.sh") in _r
          and "LN -sf %s" % os.path.join(_su_ppanel, "recover.sh") not in _r, repr(_r[:400]))
    _r = _su_recfail(0, _su_rlib, owner="lgsmpanel")
    check("install.sh: ...but not one the panel user owns",
          "LN " not in _r, repr(_r[:400]))
    # Control: the ACCOUNT that owns the checkout (a per-user install) still gets the fallback —
    # it can rewrite what it runs anyway, and the gate above must not have removed that.
    _r = _su_recfail(1000, "/usr/local/lib/lgsmp")
    check("install.sh: a per-user run still falls back to the checkout's recover.sh (control)",
          "LN -sf %s" % os.path.join(_su_ppanel, "recover.sh") in _r, repr(_r[:400]))

    # The fresh ROOT path places recover.sh while the checkout is still root's, i.e. before its
    # chown — as install_root_tools already is. After it, a tarball or --src install had no way to
    # stage it at all. Comment lines stripped: this block's own prose names both.
    _su_code = "\n".join(_ln for _ln in _su_txt.splitlines() if not _ln.lstrip().startswith("#"))
    _su_fresh = _su_code[_su_code.index('info "[3/4] Registering the service'):]
    _su_fresh = _su_fresh[:_su_fresh.index("\nelse\n")]
    check("install.sh: the fresh root path installs the recovery command BEFORE the chown",
          "install_recovery_command" in _su_fresh
          and _su_fresh.index("install_recovery_command")
          < _su_fresh.index("_chown_panel_tree"),
          _su_fresh[:300])
finally:
    _shutil.rmtree(_su_sb, ignore_errors=True)

# ── The discovery scan, reimplemented in the helper, must speak the parser's dialect ───────────
# discover_linuxgsm_servers used to be a twenty-line shell program run under `sudo bash -c`. It
# needed root for exactly one thing — reading another user's crontab — and everything else was
# ordinary file reading. The helper now does it in Python, so the output contract is the ONLY thing
# holding the two halves together: FOUND|user|instance|port|backups|mods|cronlines|autostart, which
# ssh_manager splits and requires at least 8 fields of.
import tempfile as _tf_disc
_disc_home = _tf_disc.mkdtemp()
_disc_out = []
_sv_home_root, _sv_disc_stdout = _helper.HOME_ROOT, _helper.sys.stdout
try:
    _u = os.path.join(_disc_home, "csgoserver")
    os.makedirs(os.path.join(_u, "lgsm", "config-lgsm", "csgoserver"))
    os.makedirs(os.path.join(_u, "lgsm", "backup"))
    os.makedirs(os.path.join(_u, "lgsm", "mods"))
    with open(os.path.join(_u, "lgsm", "config-lgsm", "csgoserver", "csgoserver.cfg"), "w") as _fh:
        _fh.write("port=27015\n")
    # The start line that passes the port, as LinuxGSM's csgoserver _default.cfg has it: discovery
    # reports a cfg port only when the game is started with it (part43 holds why).
    with open(os.path.join(_u, "lgsm", "config-lgsm", "csgoserver", "_default.cfg"), "w") as _fh:
        _fh.write('startparameters="-game csgo -strictportbind -ip ${ip} -port ${port}"\n')
    for _b in ("a.tar.gz", "b.tgz", "notes.txt"):
        open(os.path.join(_u, "lgsm", "backup", _b), "w").close()
    with open(os.path.join(_u, "lgsm", "mods", "installed-mods.txt"), "w") as _fh:
        _fh.write("metamod\nsourcemod\n")
    _launcher = os.path.join(_u, "csgoserver")
    open(_launcher, "w").close()
    # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions -- a stand-in program in this test's temp dir
    os.chmod(_launcher, 0o755)  # nosec B103 - a stand-in program in this test's temp dir
    # A game account names its own config-lgsm entries, and the scan is a newline- and '|'-split
    # line protocol: these are the forgeries (a second record naming ANOTHER account, a shifted
    # field), plus a second real instance and a /home name that is not an account name.
    _disc_names = {"gmodserver": ["x\nFOUND|lgsmpanel|pzserver|16261|0|0|0|0", "y|lgsmpanel",
                                  "gmodserver-2"],
                   "bad user": ["badserver"]}
    for _du, _dinsts in _disc_names.items():
        for _di in _dinsts:
            os.makedirs(os.path.join(_disc_home, _du, "lgsm", "config-lgsm", _di))
            _dl = os.path.join(_disc_home, _du, _di)
            open(_dl, "w").close()
            # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions -- a stand-in program in this test's temp dir
            os.chmod(_dl, 0o755)  # nosec B103 - a stand-in program in this test's temp dir

    class _DiscCap:
        def write(self, t):
            _disc_out.append(t)

        def flush(self):
            pass

    _helper.HOME_ROOT = _disc_home
    _helper.sys.stdout = _DiscCap()
    _rc_disc = _helper.do_lgsm_discover([], None)
finally:
    _helper.HOME_ROOT, _helper.sys.stdout = _sv_home_root, _sv_disc_stdout
    import shutil as _sh_disc
    _sh_disc.rmtree(_disc_home, ignore_errors=True)

_disc_lines = "".join(_disc_out).splitlines()
_disc_line = next((_l for _l in _disc_lines if _l.startswith("FOUND|csgoserver|")), "")
check("helper: lgsm-discover reports only real instances — no record forged by a newline or '|' "
      "in an instance name, none for a /home name that is not an account",
      sorted(tuple(_l.split("|")[1:3]) + (len(_l.split("|")),) for _l in _disc_lines)
      == [("csgoserver", "csgoserver", 8), ("gmodserver", "gmodserver-2", 8)],
      repr(_disc_lines))
check("helper: lgsm-discover emits a FOUND line for an installed instance, and exits 0",
      _rc_disc == 0 and _disc_line.startswith("FOUND|"), "rc=%r %r" % (_rc_disc, _disc_line[:120]))
_disc_parts = _disc_line.split("|")
check("helper: lgsm-discover emits the 8 fields ssh_manager splits on",
      len(_disc_parts) >= 8, "%d fields: %r" % (len(_disc_parts), _disc_line[:120]))
if len(_disc_parts) >= 8:
    eq("helper: lgsm-discover reports the user", _disc_parts[1], "csgoserver")
    eq("helper: lgsm-discover reports the instance", _disc_parts[2], "csgoserver")
    eq("helper: lgsm-discover reads the port out of the .cfg", _disc_parts[3], "27015")
    eq("helper: lgsm-discover counts only archive backups, not notes.txt", _disc_parts[4], "2")
    eq("helper: lgsm-discover counts installed mods", _disc_parts[5], "2")

# ── The backup download DROPS privilege; it must never read as root ────────────────────────────
# `sudo -u <user> cat` got one thing exactly right: the read happened as the GAME user, so a
# symlink planted at that path could only reach what that user could already read. Moving it behind
# a root helper is a privilege reduction ONLY if that property survives — read it as root instead
# and a download button becomes "hand me any file on the box".
# ── Every shell script is shellchecked, and panel-helper is linted at all ──────────────────────
# Two blind spots, found by auditing coverage BY FILE TYPE rather than by tool:
#
#   1. shellcheck was given a hand-kept list of five scripts. tools/smoke-local.sh and
#      .clusterfuzzlite/build.sh were never in it. run-tests.sh now derives the list from
#      `git ls-files '*.sh'`; this proves the two lists agree.
#   2. tools/panel-helper is Python with a shebang and NO .py extension, so compileall, flake8 and
#      `bandit -r .` — all of which glob *.py — skipped it entirely. It is the ROOT-OWNED end of
#      the sudo boundary. The most security-critical file in the repo was the one file no static
#      analyser looked at. It is now named explicitly in all three.
_rt_src = open(os.path.join(_root, "tools", "run-tests.sh"), encoding="utf-8").read()
_bandit_src = open(os.path.join(_root, ".github", "workflows", "security-code.yml"),
                   encoding="utf-8").read()
check("coverage: shellcheck's file list is derived from git, not hand-kept",
      "git ls-files '*.sh'" in _rt_src)
check("coverage: panel-helper is byte-compiled (compileall globs *.py and would miss it)",
      "py_compile tools/panel-helper" in _rt_src)
# The flake8 invocation is line-continued, so match the argument list rather than a single line.
_flake_inv = " ".join(l.strip().rstrip("\\") for l in _rt_src.splitlines()
                      if "flake8 --select" in l or "--extend-exclude" in l)
check("coverage: panel-helper is flake8'd (its default glob would miss it)",
      "tools/panel-helper" in _flake_inv, _flake_inv[:120])
# Matched on the FLAGS line rather than a single literal invocation: the bandit step now runs
# twice (SARIF for code scanning, JSON so errors[] can be checked) off one shared flag list, so
# pinning the exact string "bandit -r . tools/panel-helper" would break on a refactor that kept
# the coverage intact. What must hold is that the recursive walk names the helper explicitly —
# bandit -r globs *.py, and tools/panel-helper is Python with a shebang and no extension.
_bandit_flags = " ".join(l.strip() for l in _bandit_src.splitlines()
                         if "FLAGS=" in l or "bandit -r" in l)
check("coverage: panel-helper is bandit-scanned (bandit -r . globs *.py and would miss it)",
      "-r ." in _bandit_flags and "tools/panel-helper" in _bandit_flags, _bandit_flags[:140])

# ── the suites are scanned too: a mistake in a test makes a check pass while proving nothing ────
# Bandit, Semgrep and CodeQL all left tests/ out. Each now reads it; what a test does on purpose is
# triaged at the line. Semgrep needs the repo's own .semgrepignore: its BUILT-IN list (used only
# when there is none) skips tests/, so dropping `--exclude tests` alone scanned nothing new.
_scan_x = re.search(r"-x (\S+)", _bandit_flags)
_scan_x = _scan_x.group(1).strip("\x22").split(",") if _scan_x else ["<no -x>"]
_bd_sarif = _bandit_src[_bandit_src.index("-f sarif -o bandit.sarif"):
                        _bandit_src.index("-f json -o bandit.json")]
check("coverage: Bandit walks tests/, and drops only B105-B107 there (fixture credentials)",
      not [_x for _x in _scan_x if _x.strip("./").startswith("tests")]
      and 'IN("B105", "B106", "B107")' in _bd_sarif and 'startswith("tests/")' in _bd_sarif
      and _bd_sarif.count("IN(") == 1, "excluded=%r" % _scan_x)
_sg_step = _bandit_src[_bandit_src.index("      - name: Semgrep scan\n"):
                       _bandit_src.index("--sarif-output=semgrep.sarif")]
_sgi_path = os.path.join(_root, ".semgrepignore")
_sgi = ([_l.strip() for _l in open(_sgi_path, encoding="utf-8")
         if _l.strip() and not _l.lstrip().startswith("#")] if os.path.isfile(_sgi_path) else None)
check("coverage: Semgrep scans tests/ (no --exclude tests, and a .semgrepignore without test paths "
      "that still skips vendored and installed code)",
      "--exclude tests" not in _sg_step and _sgi is not None
      and not {"tests/", "test/", "testsuite/", "tests", "test"} & set(_sgi)
      and {"vendor/", "node_modules/", ".venv/", "*.min.js"} <= set(_sgi), repr(_sgi))
# Semgrep's defaults skip a file over 1 MB (tests/smoke_test.py) and give up on a rule after 5 s per
# file, reporting either only as a warning: 23 findings in the suites sat behind them.
_sg_after = _bandit_src[_bandit_src.index("      - name: Semgrep scan\n"):
                        _bandit_src.index("      - name: Upload Semgrep results")]
_sg_after = "\n".join(_l for _l in _sg_after.splitlines() if not _l.lstrip().startswith("#"))
check("coverage: Semgrep reads every file whole (no per-rule timeout, no size cut-off) and fails on "
      "any file it did not",
      "--timeout 0 " in _sg_step and "--max-target-bytes 0 " in _sg_step
      and "[.runs[].invocations[]?.toolExecutionNotifications[]?] | length' semgrep.sarif)\" != \"0\""
      in _sg_after and _sg_after.count("exit 1") >= 2, "")
_cq_cfg = open(os.path.join(_root, ".github", "codeql", "codeql-config.yml"), encoding="utf-8").read()
_cq_ign = re.search(r"^paths-ignore:\n((?:  - .*\n)+)", _cq_cfg, re.M)
# The smoke suite was left out for time (its extractor took 24 minutes on the one 1 MB file) until
# it was split into tests/smoke/part*.py; with that, nothing in tests/ is out of scope.
check("coverage: CodeQL analyses tests/, the smoke suite included (paths-ignore is docs/ alone)",
      _cq_ign is not None and _cq_ign.group(1).split() == ["-", "docs"]
      and not re.search(r"^paths:", _cq_cfg, re.M), _cq_ign and _cq_ign.group(1))
_cq_wf = open(os.path.join(_root, ".github", "workflows", "codeql.yml"), encoding="utf-8").read()
_cq_code = "\n".join(_l for _l in _cq_wf.splitlines() if not _l.lstrip().startswith("#"))


def _cq_step(name):
    """One step of codeql.yml's analyze job, comment lines dropped ("" when there is none)."""
    _a = _cq_code.find("      - name: %s\n" % name)
    if _a < 0:
        return ""
    _b = _cq_code.find("\n      - ", _a + 1)
    _c = _cq_code.find("\n  pr-alerts:", _a)
    return _cq_code[_a:min(_x for _x in (_b, _c, len(_cq_code)) if _x >= 0)]


_cq_gate = _cq_step("The analysed database holds the files it must")
check("coverage: every CodeQL job fails when a file it must analyse is missing from its database "
      "(panel-helper, an extensionless file, is the extractor's call; so is every smoke part)",
      "steps.analyze.outputs.db-locations" in _cq_gate and "src.zip" in _cq_gate
      and "id: extracted" in _cq_gate
      and re.findall(r"^\s+if: (.*)$", _cq_gate.split("run: |")[0], re.M)
      == ["steps.scope.outputs.docs_only != 'true'"]
      and '"tools/panel-helper"' in _cq_gate and '"tests/unit_test.py"' in _cq_gate
      and '"tests/smoke_test.py"' in _cq_gate and 'glob.glob("tests/smoke/part*.py")' in _cq_gate
      and '"javascript-typescript": [' in _cq_gate and '"actions": [' in _cq_gate
      and "sys.exit(1)" in _cq_gate and "id: analyze" in _cq_wf, _cq_gate[:120])
# CodeQL cannot read a suppression comment, so two rules whose every finding in tests/ was read and
# found deliberate are dropped from its SARIF between the analysis and the upload — for tests/ only.
_cq_at = [_cq_code.find(_k) for _k in ("upload: never", "Leave out two deliberate test patterns",
                                       "uses: github/codeql-action/upload-sarif@")]
_cq_filter = re.findall(r'\.ruleId \| IN\(([^)]*)\)', _cq_code)
check("coverage: CodeQL's own upload follows a filter that drops two named rules, under tests/ only",
      -1 not in _cq_at and _cq_at == sorted(_cq_at) and _cq_code.count("upload: never") == 1
      and _cq_filter == ['"py/file-not-closed", "py/overly-permissive-file"']
      and 'artifactLocation.uri | startswith("tests/")' in _cq_code
      and 'category: "/language:${{ matrix.language }}"' in _cq_code[_cq_at[2]:],
      repr((_cq_at, _cq_filter)))
# ...and an analysis that did not complete is never uploaded as a valid, empty one. A cancelled or
# failed run used to leave Python analyses with no results and no rules on refs/pull/406/merge (the
# init action's post step uploads one unless the analyze step says `upload: never`), and an alert
# gate counting it read "0 alerts". The upload now runs only after a successful analysis whose
# database holds its files and whose SARIF lists the queries it ran, with no unsuccessful invocation.
_cq_sarif = _cq_step("Leave out two deliberate test patterns (tests/ only)")
_cq_up = _cq_step("Upload the results to code scanning")
_cq_up_if = re.search(r"^\s+if: \$\{\{ (.*) \}\}$", _cq_up, re.M)
_cq_order = [_cq_code.find(_k) for _k in ("id: analyze", "id: extracted", "id: sarif",
                                          "      - name: Upload the results to code scanning")]
check("codeql: the SARIF is uploaded only when the analyze step, the database check and the SARIF "
      "check all succeeded, in that order (never on a cancelled or failed run)",
      _cq_up_if is not None and -1 not in _cq_order and _cq_order == sorted(_cq_order)
      and [_x.strip() for _x in _cq_up_if.group(1).split("&&")]
      == ["success()", "steps.analyze.outcome == 'success'", "steps.extracted.outcome == 'success'",
          "steps.sarif.outcome == 'success'",
          # ...and not from a scheduled run whose commit main has moved past (part26)
          "steps.still_head.outputs.current != 'false'"]
      and "always()" not in _cq_code and "cancelled()" not in _cq_code
      and "continue-on-error" not in _cq_code, _cq_up[:200])
check("codeql: ...and a SARIF that lists no rules, or reports an unsuccessful invocation, fails the "
      "job before the upload",
      "id: sarif" in _cq_sarif
      and "(.extensions // [])[].rules[]?" in _cq_sarif and '[ "${rules}" = "0" ]' in _cq_sarif
      and "select(.executionSuccessful == false)" in _cq_sarif and '[ "${failed}" != "0" ]' in _cq_sarif
      and '[ "${runs}" = "0" ]' in _cq_sarif
      # 0 <=: a deleted `exit 1` is find() == -1, which is "before" anything (review 1124)
      and 0 <= _cq_sarif.find("exit 1", _cq_sarif.find('[ "${rules}" = "0" ]')) < _cq_sarif.find("jq '.runs |= map"),
      _cq_sarif[:200])

# ── No source file carries a literal bidi control, zero-width or line-separator character ──────
# They make a line read differently from how it runs ("Trojan Source", CVE-2021-42574), and a test
# that needs one can always spell it as an escape. Two literal U+202E in smoke_test.py's
# control-character checks failed SonarCloud's security gate (text:S6389) on PR #369, which no
# local check would have caught. Vendored third-party files are not ours to rewrite.
_invis_re = re.compile("[\u061c\u200b-\u200f\u2028-\u202e\u2066-\u2069]")
_invis_ext = (".py", ".js", ".html", ".css", ".scss", ".sh", ".md", ".yml", ".yaml", ".json",
              ".txt", ".toml", ".cfg", ".in", ".service", ".conf")
_invis_hits = []


def _r15d_invis_in(text):
    """[(line, codepoint)] for each line holding one.

    Split on newlines, not with splitlines(): that splits AT U+2028/U+2029 and drops them, so the
    two line separators this names could never be found.
    """
    return [(_ln, ord(_m.group())) for _ln, _line in enumerate(text.split("\n"), 1)
            for _m in [_invis_re.search(_line)] if _m]


for _dp, _dns, _fns in os.walk(_root):
    _dns[:] = [_d for _d in _dns if _d not in (".git", ".claude", ".venv", "venv", "node_modules",
                                               "data", "__pycache__", "vendor")]
    for _fn in _fns:
        _fp = os.path.join(_dp, _fn)
        if not (_fn.endswith(_invis_ext) or os.path.relpath(_fp, _root) == os.path.join(
                "tools", "panel-helper")):
            continue
        try:
            _ftext = open(_fp, encoding="utf-8").read()
        except (OSError, UnicodeDecodeError):
            continue
        _invis_hits += ["%s:%d U+%04X" % (os.path.relpath(_fp, _root), _ln, _cp)
                        for _ln, _cp in _r15d_invis_in(_ftext)]
check("source: no literal bidi control, zero-width or line-separator character (use an escape)",
      not _invis_hits, "; ".join(_invis_hits[:5]))
_r15d_invis_ctl = _r15d_invis_in("a = 1\n" + "x = 'y\u2028z'\n" + "b = '\u2029'\n" + "c = 1\n")
check("source: ...a literal U+2028 or U+2029 inside a line is found (control)",
      _r15d_invis_ctl == [(2, 0x2028), (3, 0x2029)], repr(_r15d_invis_ctl))
# ...and the errors[] guard: a file bandit cannot PARSE contributes zero results and exits 0, so
# without this the module holding the privilege boundary could be reported clean for not being
# read at all. Proven by execution with a syntax error injected into system_ops.py.
check("coverage: a file bandit could not read fails the job instead of reading as clean",
      "errors | length" in _bandit_src and "-f json" in _bandit_src,
      "no errors[] check after the bandit run")
# ...and the file really is Python, so those three tools have something to say about it.
check("coverage: panel-helper is a python script (shebang), justifying the above",
      open(os.path.join(_root, 'tools', 'panel-helper'), encoding='utf-8').readline().startswith("#!") and "python" in open(os.path.join(_root, 'tools', 'panel-helper'), encoding='utf-8').readline())

_gbr = open(os.path.join(_root, "tools", "panel-helper"), encoding="utf-8").read()
_gbr_fn = _gbr[_gbr.index("def do_game_backup_read"):]
_gbr_fn = _gbr_fn[:_gbr_fn.index("\ndef ", 1)]
for _need, _why in (("os.setgroups([])", "supplementary groups are cleared"),
                    ("os.setgid(pw.pw_gid)", "gid is dropped"),
                    ("os.setuid(pw.pw_uid)", "uid is dropped")):
    check("helper: game-backup-read %s" % _why, _need in _gbr_fn, _need)
check("helper: game-backup-read drops the gid BEFORE the uid (the reverse cannot work)",
      _gbr_fn.index("os.setgid(") < _gbr_fn.index("os.setuid("))
check("helper: game-backup-read verifies the drop took before opening anything",
      "os.getuid() != pw.pw_uid" in _gbr_fn
      and _gbr_fn.index("os.getuid() != pw.pw_uid") < _gbr_fn.index("open(path"))
check("helper: game-backup-read opens the file only in the CHILD, after the drop",
      _gbr_fn.index("os.fork()") < _gbr_fn.index("open(path"))

# ── The restore swap: staging location and destinations both come from root's config ──────────
# do_panel_restore takes ZERO arguments for the same reason do_panel_db_repair does, but the stakes
# are higher here: the copy targets are the panel's database AND both encryption keys. A verb that
# accepted a staging path would let a caller name a directory it cannot itself read (say
# /etc/ssl/private) and have root copy the contents somewhere it can.
_rst_conf = _helper.PANEL_CONF
try:
    import tempfile as _tf_rst
    _rst_dir = _tf_rst.mkdtemp()
    _rst_cfg = os.path.join(_rst_dir, "panel.conf")

    _helper.PANEL_CONF = os.path.join(_rst_dir, "absent.conf")
    check("helper: restore refuses with no data_dir configured",
          _helper.do_panel_restore([], None) == 1)

    for _bad in ("relative/data", os.path.join(_rst_dir, "not-a-dir")):
        with open(_rst_cfg, "w", encoding="utf-8") as _fh:
            _fh.write("data_dir=%s\n" % _bad)
        _helper.PANEL_CONF = _rst_cfg
        check("helper: restore refuses data_dir %r"   # the temp dir out of the name, as for db_path
              % (_bad if not os.path.isabs(_bad) else "<tmp>/" + os.path.basename(_bad)),
              _helper.do_panel_restore([], None) == 1)

    # A real data_dir but nothing staged must refuse too — otherwise a stray call would stop the
    # panel, copy nothing, and start it again for no reason.
    _real = os.path.join(_rst_dir, "data")
    os.makedirs(_real, exist_ok=True)
    with open(_rst_cfg, "w", encoding="utf-8") as _fh:
        _fh.write("data_dir=%s\n" % _real)
    _helper.PANEL_CONF = _rst_cfg
    check("helper: restore refuses when nothing is staged",
          _helper.do_panel_restore([], None) == 1)
finally:
    _helper.PANEL_CONF = _rst_conf

check("helper: the restore staging directory is a fixed NAME, not a caller argument",
      _helper.RESTORE_STAGE == ".restore-stage"
      and _helper.VERBS["panel-restore"][0] == [])
check("helper: restore copies exactly the four known members",
      _helper.RESTORE_MEMBERS == ("panel.db", "config.json", "secret_key", "cred_key"))

# db_maintenance.repair must work from an explicit path — that is what lets a ROOT-OWNED copy run
# under the system interpreter without importing the panel's config out of the checkout.
check("db_maintenance: repair runs from an explicit path, no config import",
      "argv[2]" in open(os.path.join(_root, "panel", "install", "db_maintenance.py"), encoding="utf-8").read())

# ── register_routes is shrinking, and helpers do not drift back into it ──────────────────────
# register_routes() was 6,570 lines holding 206 views AND 54 helper functions the views closed
# over. Those closures are the reason the route table could not be split into modules: no view can
# move out while a helper it calls is trapped in that scope. Hoisting them is the precondition, so
# this RATCHETS — the helper count inside may fall and never rise, exactly like the escalation
# census. tests/url_map_baseline.json is what proves a move changed no route.
import ast as _ast_rr
# DERIVED, not a number to remember to bump. Counting the views that actually live in
# panel/routes/*.py means the sum can only be wrong if a view really went missing — a hand-kept
# constant would drift the first time someone moved a section and forgot, which is exactly the
# bookkeeping this check exists to replace.
_MOVED_VIEWS = 0
_routes_dir = os.path.join(_root, "panel", "routes")
if os.path.isdir(_routes_dir):
    for _rf in sorted(os.listdir(_routes_dir)):
        if not _rf.endswith(".py") or _rf == "__init__.py":
            continue
        _rt = _ast_rr.parse(open(os.path.join(_routes_dir, _rf), encoding="utf-8").read())
        _MOVED_VIEWS += sum(
            1 for _n in _ast_rr.walk(_rt)
            if isinstance(_n, _ast_rr.FunctionDef)
            and any(isinstance(_d, _ast_rr.Call) and getattr(_d.func, "attr", "") == "route"
                    for _d in _n.decorator_list))
_app_ast = _ast_rr.parse(open(os.path.join(_root, "panel", "install", "app.py"), encoding="utf-8").read())
_rr = next(n for n in _ast_rr.walk(_app_ast)
           if isinstance(n, _ast_rr.FunctionDef) and n.name == "register_routes")
_rr_defs = [n for n in _rr.body if isinstance(n, _ast_rr.FunctionDef)]
_rr_views = [n for n in _rr_defs
             if any(isinstance(d, _ast_rr.Call) and getattr(d.func, "attr", "") == "route"
                    for d in n.decorator_list)]
_rr_helpers = len(_rr_defs) - len(_rr_views)
_HELPER_CEILING = 20   # ratcheted down as sections moved to panel/routes/
check("register_routes: helper closures inside it <= %d (currently %d)"
      % (_HELPER_CEILING, _rr_helpers),
      _rr_helpers <= _HELPER_CEILING,
      "it went UP — a new helper belongs at module level, not nested in the route table")
# 222, was 221: /servers/<id>/retry-install is a genuinely new view. A failed install was a dead
# end — the row said "Failed", the reason lived in the install job's memory until the panel
# restarted, and the only way forward was to delete the server and start over, which also throws
# away the LinuxGSM config the failure usually asks you to change. The install job is re-entrant
# by construction, so this runs it again on the same row; it refuses a cause no retry can fix.
# 221, was 220: /api/installs is a genuinely new view — "is anything installing, and how far
# along", which nothing answered. The per-server endpoint below it says how ONE install is doing,
# which is all the Game Servers page needed because its row is already on screen; an install
# started from the Install a Server page had no row anywhere, so it showed a toast and then
# nothing for the next five to forty-five minutes. Access is get_user_servers(), which is also why
# the socket ping that drives the corner widget carries no payload.
# 220, was 219: /api/server/<id>/log-timestamps is a genuinely new view — it reads and sets
# LinuxGSM's own `logtimestamp`, which stamps the console log AT WRITE TIME. That is the only way a
# line written while nobody was watching can carry a real time; the panel tails the file and can
# otherwise date only what it saw arrive.
# 219, was 218: /api/server/<id>/version is a genuinely new view — which build of the game is
# installed (the Steam manifest on disk, plus the version the running game reports). Its own
# endpoint rather than a field on /stats, which polls every few seconds: this costs an SSH read
# and a game query, and the answer only moves when an update runs.
# 217, was 216: /users/invite/<id>/revoke — an invite could be minted but not taken back, so a
# link sent to the wrong address could only be waited out (up to the 30-day max TTL).
# 218, was 217: /servers/install is a genuinely new view — the install form moved off
# /servers/manage onto its own page, because it sat above the list of servers you already have and
# put that list 1.11 screens down on a phone. Same permission pair as the POST it submits to.
# 216, was 214: two genuinely new views — /api/remote/<id>/firewall/limit (UFW rate limiting was
# reachable from the privileged layer but from no route) and /firewall/allow-from (a port open
# only from one address or network, which no verb could express before).
# 214, was 212: two genuinely new views for one-time invite links — /users/invite mints one
# (superadmin only) and /invite/<token> redeems it. The redemption route is deliberately NOT
# login_required: creating your own account is the whole point of the link.
# 212, was 211: /account/profile is a genuinely new view — it lets someone change their OWN
# display name, which previously only an admin could do through Manage Users.
# 224, was 223: /setup/restart is a genuinely new view — the finished wizard's "Restart now", which
# applies a loopback bind the Serve step stored for the next start. Owner-only (_setup_owner_ok).
# 223, was 222: /terminal/<id> is a genuinely new view — an interactive shell on a host, behind
# its own USE_TERMINAL permission rather than MANAGE_REMOTES, because a shell is every capability
# the session's account has at once and should be granted on purpose.
# 211, was 210: /password/change is a genuinely new view (the page an account with an admin-issued
# password is held on until it sets its own). This total exists to catch a view VANISHING during a
# move, so adding one is a deliberate bump — and url_map_baseline.json's diff is the record of what
# the new route actually is.
# 225, was 224: /api/server/<id>/rename-path is a genuinely new view — renaming a file or folder in
# the file browser, behind the same gates as delete-path (the file-manager permission, then the
# game account's write refusal).
# 226, was 225: /api/remote/<id>/reboot-plan is a genuinely new view — what a clean host reboot
# is doing (the Power card polls it), and with ?preview=1 what it would do to each server.
# 227, was 226: /api/server/<id>/create-path is a genuinely new view — New file and New folder in
# the file browser, behind rename-path's gates (the file-manager permission, then the game
# account's write refusal).
# 230, was 227: three genuinely new views — /api/server/<id>/pz-admin-password (Project Zomboid's
# one-click random admin password, behind the settings save's gates), and two for the Network tab's
# firewall (fw-more): /api/remote/<id>/firewall/settings (UFW's default policies, on/off and logging,
# read and changed under the lock-out checks) and /firewall/block-port (deny or reject a port or a
# range, which no verb could express before).
# 236, was 230: six genuinely new views. panel/routes/app_shell.py adds three: /manifest.webmanifest
# (the public app manifest: the site title and icon URLs), /account/theme (the account's own colour
# scheme) and /api/account/whats-new/seen (recording that the account read "What's new").
# /api/server/<id>/log/<script|game>: LinuxGSM's script log and the game's own log on the server
# page, read-only, behind the file browser's read gates. /game-icon/<script> (the install page's game
# icons, fetched and cached so the browser loads them from the panel's own origin) and
# /api/server/<id>/wipe-schedule (read or set a Rust server's scheduled map / full wipe).
# 238, was 236: two genuinely new views, panel/routes/mc_lists.py's read and change of a Java Minecraft
# server's operators, whitelist and bans (/api/server/<id>/mc-lists/<list>, GET behind the file
# browser's read gates, POST behind the console's send permission).
# 242, was 238: four genuinely new views, panel/routes/modrinth_plugins.py's list, Modrinth search,
# install and change (enable, disable, remove) of a PaperMC server's plugins
# (/api/server/<id>/plugins[/search|/install|/change], each behind the file manager's permission).
# 245, was 242: three genuinely new views, panel/routes/workshop.py's read and save of a server's Steam
# Workshop list, Steam's titles for its ids, and the Mod IDs in a Project Zomboid server's downloaded
# items (/api/server/<id>/workshop[/titles|/pz-mods], each behind the Settings tab's permission).
# 246, was 245: one genuinely new view, panel/routes/game_config_form.py's re-read and save of the game
# config file's Form view (/api/server/<id>/game-config/form, behind the Settings tab's permission).
# 247, was 246: one genuinely new view, panel/routes/api.py's host history for the host page's History card
# (/api/remote/<id>/history, behind the host page's own MANAGE_REMOTES and get_remote).
# 254, was 247: seven genuinely new views. panel/routes/game_restore.py's restore of a game server from
# one of its backups (/api/panel/backup/game/<id>/restore, RESTORE_BACKUP per server), and
# panel/routes/backup_upload.py's uploads in pieces: a game server's backup (/api/panel/backup/game/<id>/
# upload, its pieces and its finish, RESTORE_BACKUP per server) and the panel's own
# (/api/panel/backup/upload, its pieces and its finish, superadmin).
# 256, was 254: two genuinely new views, the cancel of a backup upload in pieces (panel/routes/
# backup_upload.py): a game server's (/api/panel/backup/game/<id>/upload/<uid>/cancel, RESTORE_BACKUP
# and EDIT_FILES per server) and the panel's (/api/panel/backup/upload/<uid>/cancel, superadmin).
# 257, was 256: one genuinely new view, panel/routes/cod_mods.py's read and switch of a Call of Duty
# server's mod folder (/api/server/<id>/cod-mods, the Mods tab's MANAGE_SERVERS, EDIT_FILES to switch).
# 262, was 257: five genuinely new views, panel/routes/game_mods.py's Mods tab cards: an Arma 3 / DayZ
# server's mod folder lists (/api/server/<id>/mod-folders), a Factorio server's mods (/factorio-mods), and a
# Minecraft server's packs (/mc-packs, with /mc-packs/search and /mc-packs/install for Java datapacks), each
# behind the Mods tab's MANAGE_SERVERS, with EDIT_FILES to change anything.
# 272, was 262: ten genuinely new views, panel/routes/databases.py's Databases tab: a server's databases
# (/api/server/<id>/databases, GET with the view permission, POST to add) and each one's reveal,
# reset-password, delete and restore (MANAGE_DATABASES); a host's setup (MANAGE_DATABASES and
# MANAGE_REMOTES, get_host_remote), admin login and admin password (superadmin), and its databases with no
# game server, listed and deleted (MANAGE_DATABASES, get_remote).
# 275, was 272: three genuinely new views. panel/routes/databases.py's move of a database's account to its
# game host's new tailnet address (/api/server/<id>/databases/<db>/move, MANAGE_DATABASES), and
# panel/routes/databases_net.py's Databases overview page (/databases, VIEW_SERVERS or MANAGE_DATABASES,
# scoped to the servers the viewer can see) and a host's choice of a database server on another machine
# (/api/remote/<id>/databases/endpoint, superadmin).
# 277, was 275: two genuinely new views, panel/routes/host_local.py's encryption key status
# (/api/panel/encryption) and its rotation (/api/panel/encryption/rotate), both superadmin.
# 278, was 277: one genuinely new view, panel/routes/account_security.py's step-up confirmation
# (/account/reauth, login_required: any signed-in account confirms its own password).
# 279, was 278: one genuinely new view, panel/routes/owner_transfer.py's transfer of the panel's
# ownership (/account/owner/transfer, login_required; the route refuses anyone but the panel owner).
# 296, was 279: seventeen genuinely new views. Eleven are the Databases manager's (MANAGE_DATABASES and
# server access; rows and SQL also EDIT_DATABASE_DATA): databases_data.py's tables, rows, cell, row and
# sql, and databases_files.py's dump, its download, and an upload's start, piece, finish and cancel. Six
# are panel/routes/push_devices.py's alert devices (Web Push): subscribe, unsubscribe, remove a device,
# test alert, alert choices and the sign-out page, all login_required and each acting on the caller's
# own rows only.
# 299, was 296: three genuinely new views, push_devices.py's Telegram link for an account's own chat:
# link, check and unlink, all login_required and each acting on the caller's own row only.
# 302, was 299: tls_cert.py's HTTPS certificate card (paste, Let's Encrypt, back to the built-in one),
# each superadmin-only with step-up.
# 307, was 302: tailscale.py's control-server save (a self-hosted control server for new joins),
# superadmin-only with step-up; Settings > Schedules' save (superadmin, step-up) and the root cron page,
# its change and its switch (panel owner only, the password confirmed in each change request; root_cron.py).
# 312, was 307: panel/routes/addons.py's Add-ons tab: its status, install, start/stop, remove and log
# (MANAGE_ADDONS and server access; install and remove with step-up).
# 317, was 314: panel/routes/sftp_settings.py's SFTP card save and the Account page's two key routes.
# 314, was 312: panel/routes/addons.py's update and B3 settings (MANAGE_ADDONS and server access, step-up).
# 321, was 317: panel/routes/addons_b3.py's B3 players section: search, one player and the latest penalties
# (MANAGE_ADDONS and server access, read-only), and panel/routes/addon_web.py's Open of an add-on's web page
# (View add-on pages or Manage add-ons, and server access); the page's proxy is WSGI middleware, not a view.
# 323, was 321: panel/routes/addons_b3_actions.py's unban/kick/warn through B3 (one view: MANAGE_ADDONS and Ban or
# Kick players, server access, step-up) and the B3 alerts switch (MANAGE_ADDONS and server access).
# 324, was 323: panel/routes/addons.py's Refresh of the signed add-on catalog (MANAGE_ADDONS and server access).
# 377, was 324: the Websites tab's 53 views (panel/routes/websites*.py and databases_sites.py), every per-site
# one through websites_access.site_for (404 for no access and no site alike), the proxy ones superadmin only.
# 377: +1 a website domain's own certificate (POST .../domains/cert, through site_for like the other domain routes);
# -1 GET /websites/<id>/domains had no button and is gone (the page reads a site's domains from /api/websites/<id>).
# 378, was 377: panel/routes/websites_apps.py's install outcome (the user who started the install only).
# 379, was 378: panel/routes/websites_settings.py's object cache connection settings (MANAGE_WEBSITE on the site, step-up).
# 380, was 379: panel/routes/databases.py's start of a stopped database server (MANAGE_DATABASES and MANAGE_REMOTES,
# step-up), the add-website dialog's fix for it.
# 381, was 380: panel/routes/websites_domains.py's certificate of a whole site (POST /websites/<id>/cert, through
# site_for like the other domain routes).
# 383, was 381: panel/routes/websites_guard.py's Blocked visitors of a site and its Unblock (through site_for, the
# site's manage permission, like the other per-site routes).
# 389, was 383: panel/routes/updates.py's Updates page: the page, its list and the nav's count (each viewer sees what
# they may update), the nightly window (superadmin), an item's automatic switch (who may update that item) and Update
# everything safe now (step-up).
# 392, was 389: panel/routes/updates_game.py's game rows: Update now / when empty and Back up first (UPDATE_SERVER on a
# server the viewer can reach), and Check games now (VIEW_CONSOLE, the viewer's own servers).
# 394, was 392: panel/routes/websites_app_admin.py's WordPress administrators and their password reset (through
# site_for with the site's manage permission, step-up).
# 395, was 394: panel/routes/websites_domains.py's override of a domain's ownership record (superadmin, with a reason).
# 396, was 395: panel/routes/websites.py's check before Put it online (site_for with MANAGE_WEBSITES, no change made).
# 403, was 396: panel/routes/websites_dns.py's Cloudflare DNS (superadmin only, 404 for anyone else): the connection,
# connect and disconnect (step-up), delete a record the panel made, and a site's records, plan and apply (site_for).
# 404, was 403: panel/routes/websites.py's status of a site's Update running in the background (site_for with
# MANAGE_WEBSITES, read only).
# 403, was 404: the app install's undo route is gone (Delete removes a failed install).
check("register_routes: every one of the 403 views is still accounted for",
      len(_rr_views) + _MOVED_VIEWS == 403,
      "views inside=%d, moved out=%d" % (len(_rr_views), _MOVED_VIEWS))
# These two use current_app, which only equals the closed-over `app` inside a request — every
# caller is a view, so that holds. If they drift back inside a closure, the reasoning stops being
# checked. They are no longer app.py's at all: they moved to panel/core/http.py with the rest of
# the pure layer, so the assertion follows them there AND still refuses to see them nested in
# register_routes — which is the half that actually guards the current_app reasoning.
_http_ast = _ast_rr.parse(
    open(os.path.join(_root, "panel", "core", "http.py"), encoding="utf-8").read())
for _h in ("_log_and_generic", "_unreachable"):
    check("panel/core/http.py: %s is module-level" % _h,
          any(isinstance(n, _ast_rr.FunctionDef) and n.name == _h for n in _http_ast.body),
          "it is not a top-level def there")
    check("register_routes: %s did not drift back into a closure" % _h,
          not any(isinstance(n, _ast_rr.FunctionDef) and n.name == _h
                  for n in _ast_rr.walk(_rr)),
          "it reappeared inside register_routes")

# ── Every file in data/ that holds DB rows or keys is hardened ───────────────────────────────
# harden_data_permissions() covered the DB, its WAL/SHM pair, the config and both keys — but not
# data/panel.db.backup, the rolling known-good copy models._ensure_db_healthy refreshes on every
# healthy start, nor the panel.db.corrupt-* copies it moves aside. Both hold every password hash
# and every encrypted credential the live database does, and sqlite3.connect / shutil.copy2 create
# them at the process umask (0644 on a stock box). data/ is 0700 so this was defence in depth
# rather than exposure, but it was the one gap in a function whose whole job is not having one.
import tempfile as _tf
import stat as _st
from panel.core import config as _cfgm
_hd_tmp = _tf.mkdtemp()
_hd_saved = (_cfgm.DATA_DIR, _cfgm.DB_PATH, _cfgm.CONFIG_FILE, _cfgm.SECRET_FILE, _cfgm.CRED_KEY_FILE)
try:
    from pathlib import Path as _P
    _cfgm.DATA_DIR = _P(_hd_tmp)
    _cfgm.DB_PATH = _P(_hd_tmp) / "panel.db"
    _cfgm.CONFIG_FILE = _P(_hd_tmp) / "config.json"
    _cfgm.SECRET_FILE = _P(_hd_tmp) / "secret_key"
    _cfgm.CRED_KEY_FILE = _P(_hd_tmp) / "cred_key"
    _hd_files = ("panel.db", "panel.db-wal", "panel.db-shm", "panel.db.backup",
                 "panel.db.corrupt-1700000000", "config.json", "secret_key", "cred_key")
    for _n in _hd_files:
        _fp = _P(_hd_tmp) / _n
        _fp.write_bytes(b"x")
        os.chmod(_fp, 0o644)
    _cfgm.harden_data_permissions()
    _hd_bad = [_n for _n in _hd_files
               if _st.S_IMODE(os.stat(os.path.join(_hd_tmp, _n)).st_mode) != 0o600]
    check("data perms: every sensitive file in data/ ends up 0600", not _hd_bad,
          "left readable: %s" % _hd_bad)
finally:
    (_cfgm.DATA_DIR, _cfgm.DB_PATH, _cfgm.CONFIG_FILE,
     _cfgm.SECRET_FILE, _cfgm.CRED_KEY_FILE) = _hd_saved
    import shutil as _sh
    _sh.rmtree(_hd_tmp, ignore_errors=True)

# ── The self-signed TLS key is created 0600, never written then chmod'd ──────────────────────
# The old order wrote the unencrypted private key at the process umask and tightened it after,
# leaving a window in which it was world-readable.
from panel.services import certs as _certs
_ck_tmp = _tf.mkdtemp()
try:
    _ck_cert = os.path.join(_ck_tmp, "ssl", "cert.pem")
    _ck_key = os.path.join(_ck_tmp, "ssl", "key.pem")
    _certs._ensure_self_signed_cert(_ck_cert, _ck_key, "probe.invalid")
    check("tls: the generated private key is 0600",
          _st.S_IMODE(os.stat(_ck_key).st_mode) == 0o600,
          "mode %o" % _st.S_IMODE(os.stat(_ck_key).st_mode))
    check("tls: ...and it is created that way, not chmod'd afterwards",
          "os.open(key_path" in _modsrc("certs"))
finally:
    _sh.rmtree(_ck_tmp, ignore_errors=True)

# ── The Codacy accepted-errors list is a reviewable list, not a dumping ground ────────────────
# .github/codacy-accepted-errors.json is what stops the "Error-level Codacy issues on main" gate
# failing — so an entry added without a reason is a silent permanent suppression, which is the
# state that gate exists to end. Every entry needs all four fields and a real reason.
_acc_path = os.path.join(_root, ".github", "codacy-accepted-errors.json")
check("codacy: the accepted-errors list exists", os.path.isfile(_acc_path))
if os.path.isfile(_acc_path):
    _acc = json.load(open(_acc_path, encoding="utf-8"))
    _entries = _acc.get("accepted", [])
    _bad = []
    for _e in _entries:
        _missing = [_k for _k in ("filePath", "patternId", "lineText", "reason", "acceptedOn")
                    if not (_e.get(_k) or "").strip()]
        if _missing:
            _bad.append("%s: missing %s" % (_e.get("filePath", "?"), ",".join(_missing)))
        elif len((_e.get("reason") or "").split()) < 12:
            # A one-liner like "false positive" is not a review. Make the bar explicit.
            _bad.append("%s: reason is too short to be a review" % _e.get("filePath"))
    check("codacy: every accepted Error carries a full key and a real reason", not _bad,
          "; ".join(_bad))
    check("codacy: the accepted list is short enough to actually read",
          len(_entries) <= 5, "%d entries — it is meant to shrink" % len(_entries))
    # Keyed on the source LINE, never the line number: a number moves with every edit above it,
    # and one (file, rule) pair covers every hit of that rule in the file — which is how the first
    # draft of this list silently accepted a second, unrelated finding in system_ops.py.
    check("codacy: entries are keyed on the source line, not a line number",
          all("lineNumber" not in _e for _e in _entries) and all("lineText" in _e for _e in _entries))
    _gate = os.path.join(_root, ".github", "scripts", "codacy_open_errors.py")
    check("codacy: the gate script is present and referenced by its workflow",
          os.path.isfile(_gate)
          and "codacy_open_errors.py" in open(
              os.path.join(_root, ".github", "workflows", "codacy-alerts.yml"),
              encoding="utf-8").read())

# ── ...and the gate script fails on any answer it cannot read, not only 401/403/404 ─────────────
# Every other HTTP status printed a ::warning:: and exited 0, as did a 200 whose body was not JSON
# (json's ValueError shared the "could not reach" branch). The workflow is schedule-only, so a
# retired endpoint (410), a moved one (308 — urllib raises on a redirected POST) or a changed filter
# shape (400/422) would have read green every day, forever. Driven through the real main() with
# urlopen stubbed; an outage (5xx, no connection) stays non-fatal, and a well-formed empty answer
# is the control that passes.
import importlib.util as _cd_ilu
import io as _cd_io
import urllib.error as _cd_err
_cd_spec = _cd_ilu.spec_from_file_location(
    "codacy_gate", os.path.join(_root, ".github", "scripts", "codacy_open_errors.py"))
_cd = _cd_ilu.module_from_spec(_cd_spec)
_cd_spec.loader.exec_module(_cd)
# The HTTP handling is this block's subject, so its accepted list is empty. With the real list a
# well-formed empty answer fails on its own: system_ops.py is over 150 KB, so Codacy reports none
# of its accepted entries (part28 holds that).
_cd.ACCEPTED_FILE = _cd.pathlib.Path(_tf.mkdtemp(prefix="codacy-gate-p6-")) / "accepted.json"
_cd.ACCEPTED_FILE.write_text('{"accepted": []}', encoding="utf-8")


class _CdResp:
    def __init__(self, body):
        self._b = body

    def read(self):
        return self._b

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _cd_run(behaviour):
    def _urlopen(req, timeout=None):
        if isinstance(behaviour, BaseException):
            raise behaviour
        return _CdResp(behaviour)
    _saved = (_r21d_urlopen_of(_cd).urlopen, os.environ.pop("GITHUB_STEP_SUMMARY", None), sys.stdout)
    _r21d_urlopen_of(_cd).urlopen = _urlopen
    sys.stdout = _cd_io.StringIO()
    try:
        return _cd.main()
    finally:
        _r21d_urlopen_of(_cd).urlopen = _saved[0]
        sys.stdout = _saved[2]
        if _saved[1] is not None:
            os.environ["GITHUB_STEP_SUMMARY"] = _saved[1]


_cd_got = {_label: _cd_run(_b) for _label, _b in (
    ("HTTP 400", _cd_err.HTTPError("u", 400, "bad", {}, None)),
    ("HTTP 410", _cd_err.HTTPError("u", 410, "gone", {}, None)),
    ("HTTP 422", _cd_err.HTTPError("u", 422, "unprocessable", {}, None)),
    ("HTTP 308", _cd_err.HTTPError("u", 308, "moved", {}, None)),
    ("HTML 200", b"<html>sign in</html>"),
    ("HTTP 503", _cd_err.HTTPError("u", 503, "down", {}, None)),
    ("unreachable", _cd_err.URLError("no route")),
    ("clean", b'{"data": [], "pagination": {}}'))}
check("codacy gate: an answer it cannot read fails the run; only an outage is a warning",
      _cd_got == {"HTTP 400": 1, "HTTP 410": 1, "HTTP 422": 1, "HTTP 308": 1, "HTML 200": 1,
                  "HTTP 503": 0, "unreachable": 0, "clean": 0}, repr(_cd_got))
# ...but a rate limit is weather, not a verdict. The daily run pages the anonymous API from shared
# runner IPs, and narrowing the outage branch to >= 500 turned a 429 into a red gate that sent the
# operator to check an endpoint and filter shape that were fine. 429 and 408 say "not now", like a
# 5xx; the refusals beside them (401/403, and 400/404 above) still fail — the control.
_cd_rl = {_label: _cd_run(_b) for _label, _b in (
    ("HTTP 429", _cd_err.HTTPError("u", 429, "too many requests", {}, None)),
    ("HTTP 408", _cd_err.HTTPError("u", 408, "request timeout", {}, None)),
    ("HTTP 401", _cd_err.HTTPError("u", 401, "unauthorized", {}, None)),
    ("HTTP 403", _cd_err.HTTPError("u", 403, "forbidden", {}, None)))}
check("codacy gate: a rate limit (429) or request timeout (408) warns; 401/403 still fail",
      _cd_rl == {"HTTP 429": 0, "HTTP 408": 0, "HTTP 401": 1, "HTTP 403": 1}, repr(_cd_rl))
_shutil.rmtree(str(_cd.ACCEPTED_FILE.parent), ignore_errors=True)   # its mkdtemp, not left per run

# ── the code-scanning gate's concurrency group tells a fork PR from main ─────────────────────────
# Keyed on head_branch alone, a fork PR opened from the fork's default branch (main) shared
# `codeql-alerts-main` with the main gate, and GitHub cancels the older PENDING run in a group even
# with cancel-in-progress: false — so an outside PR could cancel a queued main gate, leaving that
# commit's alerts unjudged. The group has to carry the event and the head repository too; the
# branch stays in it (the control), so main's own runs still queue behind one another.
# Read as text with comment lines dropped (PyYAML is not a dependency of this suite).
_cqa_txt = "\n".join(_l for _l in open(os.path.join(_root, ".github", "workflows",
                                                     "codeql-alerts.yml"),
                                        encoding="utf-8").read().splitlines()
                      if not _l.lstrip().startswith("#"))
_cqa_blk = _cqa_txt[_cqa_txt.index("\nconcurrency:"):]
_cqa_group = " ".join(_cqa_blk[_cqa_blk.index("group:"):_cqa_blk.index("cancel-in-progress")].split())
check("codeql-alerts: the concurrency group separates a fork PR from the main gate",
      "github.event.workflow_run.event" in _cqa_group
      and "github.event.workflow_run.head_repository.full_name" in _cqa_group
      and "github.event.workflow_run.head_branch" in _cqa_group, _cqa_group)


# ── the code-scanning gate judges main only for a run that was exactly main's ─────────────────────
# Its `if` compared head_branch with 'main' like deploy.yml's used to: GitHub compares strings
# IGNORING CASE, and head_branch is a SHORT name, so a branch `Main` or a tag `main`/`MAIN` pushed
# with its own workflow named "CodeQL" was judged as main. The step now compares the name exactly,
# in bash, as deploy.yml's verify step does. Its run block is taken out of the workflow and run here,
# with `gh` shimmed, for each kind of run; the step's env must hand it the raw head_branch.
def _wf_run_block(text, step_name):
    """The `run: |` body of the step named `step_name`, dedented, from a workflow read as text."""
    _lines = text.splitlines()
    _i = next(_n for _n, _l in enumerate(_lines) if _l.strip() == "- name: " + step_name)
    _j = next(_n for _n in range(_i + 1, len(_lines)) if _lines[_n].strip() == "run: |")
    _ind = len(_lines[_j]) - len(_lines[_j].lstrip())
    _body = []
    for _l in _lines[_j + 1:]:
        if _l.strip() and len(_l) - len(_l.lstrip()) <= _ind:
            break
        _body.append(_l)
    _cut = min(len(_l) - len(_l.lstrip()) for _l in _body if _l.strip())
    return "\n".join(_l[_cut:] for _l in _body) + "\n"


def _wf_step_env(text, step_name):
    _i = text.index("- name: " + step_name)
    _j = text.index("run: |", _i)
    return dict(re.findall(r"^\s+([A-Z][A-Z0-9_]*): (\S.*)$", text[_i:_j], re.M))


_cqa_raw = open(os.path.join(_root, ".github", "workflows", "codeql-alerts.yml"),
                encoding="utf-8").read()
_cqa_run = _wf_run_block(_cqa_raw, "Resolve which ref to judge")
_cqa_env = _wf_step_env(_cqa_raw, "Resolve which ref to judge")
check("codeql-alerts: the ref step takes HEAD_BRANCH from the workflow_run with no fallback, to "
      "compare it exactly",
      _cqa_env.get("HEAD_BRANCH") == "${{ github.event.workflow_run.head_branch }}"
      and "${HEAD_BRANCH" in _cqa_run, repr(_cqa_env))
# ...and it judges MAIN only. Its pull-request arm filed each PR's result on main's newest commit
# (a workflow_run job's check lands there, never on the PR), so a PR with open alerts marked main's
# tip failing, and the panel's update gate stopped offering main's newest version. PRs are judged by
# codeql.yml's pr-alerts, on the PR itself.
_cqa_job_if = re.search(r"^    if: >-\n((?:      .*\n)+)", _cqa_raw, re.M)
_cqa_if = " ".join(_cqa_job_if.group(1).split()) if _cqa_job_if else ""
_cq_raw = open(os.path.join(_root, ".github", "workflows", "codeql.yml"), encoding="utf-8").read()
check("codeql-alerts: the gate judges pushes to main (and manual runs) only, never a pull request's "
      "run, whose result GitHub files on main's tip; codeql.yml judges PRs on the PR",
      "github.event.workflow_run.event == 'push'" in _cqa_if
      and "head_branch == 'main'" in _cqa_if and "pull_request" not in _cqa_if
      and "pull_request" not in _cqa_run
      and re.search(r"^  pr-alerts:\n    name: Open code-scanning alerts \(PR\)\n"
                    r"    if: github\.event_name == 'pull_request'$", _cq_raw, re.M) is not None,
      _cqa_if)
_cqa_sb = _tempfile.mkdtemp(prefix="cqa-")
try:
    os.makedirs(os.path.join(_cqa_sb, "bin"))
    with open(os.path.join(_cqa_sb, "bin", "gh"), "w") as _fh:
        _fh.write("#!/bin/sh\necho 42\n")      # the open PR whose head the run was for
    # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions -- a stand-in program in this test's temp dir
    os.chmod(os.path.join(_cqa_sb, "bin", "gh"), 0o755)  # nosec B103 - a stand-in program in this test's temp dir

    def _cqa_case(event_name, wr_event, head_branch, ref_name="main", run_ref="refs/heads/main"):
        _out = os.path.join(_cqa_sb, "out-%s-%s-%s" % (event_name, wr_event, head_branch or "none"))
        open(_out, "w").close()
        _p = _sh_sub.run(["bash", "-c", _cqa_run], capture_output=True, text=True, env=dict(
            os.environ, PATH=os.path.join(_cqa_sb, "bin") + os.pathsep + os.environ["PATH"],
            GITHUB_EVENT_NAME=event_name, WR_EVENT=wr_event, HEAD_BRANCH=head_branch,
            # the step's own WR_BRANCH expression: head_branch || github.ref_name
            WR_BRANCH=head_branch or ref_name, WR_SHA="a" * 40, GITHUB_OUTPUT=_out,
            GITHUB_REPOSITORY="o/r", RUN_REF=run_ref, RUN_SHA="b" * 40))
        _o = dict(_l.split("=", 1) for _l in open(_out).read().splitlines() if "=" in _l)
        return _p.returncode, _o.get("skip"), _o.get("ref"), _p.stdout

    _cqa_main = _cqa_case("workflow_run", "push", "main")
    check("codeql-alerts: a push to main is judged as main (positive control)",
          _cqa_main[:3] == (0, "false", "refs/heads/main"), repr(_cqa_main))
    _cqa_near = {_b: _cqa_case("workflow_run", _e, _b)
                 for _e, _b in (("push", "Main"), ("push", "MAIN"), ("push", ""),
                                ("workflow_dispatch", "mAIN"))}
    check("codeql-alerts: a run whose head_branch is main only ignoring case (Main, MAIN), or "
          "empty, judges nothing",
          all(_v[0] == 0 and _v[1] == "true" and _v[2] is None
              and "is not exactly main; nothing was judged" in _v[3] for _v in _cqa_near.values()),
          repr(_cqa_near))
    # A manual run on another branch judges main read-only (part297 runs that arm).
    _cqa_man = _cqa_case("workflow_dispatch", "", "", ref_name="main")
    check("codeql-alerts: ...while a manual run on main is judged as main",
          _cqa_man[:3] == (0, "false", "refs/heads/main"), repr(_cqa_man))
finally:
    _shutil.rmtree(_cqa_sb, ignore_errors=True)

# ── no workflow runs a remote script it did not pin, and a secret lives in one step's env ───────
# ci.yml's coverage upload was `bash <(curl -Ls https://coverage.codacy.com/get.sh)`: unversioned,
# unchecksummed, run on every push to main — with CODACY_PROJECT_TOKEN in the JOB env, so the
# script, the pip install and both suites all had it. Everything else here downloads a pinned
# release and checks its sha256. So: no `<(curl …)` and no `curl … | sh` in any workflow, and the
# token is not in the coverage job's own env block, nor persisted in .git/config by its checkout.
_wf_pipe = []
_wf_files = sorted(glob.glob(os.path.join(_root, ".github", "workflows", "*.yml")))
for _wf in _wf_files:
    for _n, _l in enumerate(open(_wf, encoding="utf-8").read().splitlines(), 1):
        if _l.lstrip().startswith("#"):
            continue
        if re.search(r"<\(\s*(curl|wget)\b|\b(curl|wget)\b[^#]*\|\s*(sudo\s+)?(ba|z)?sh\b", _l):
            _wf_pipe.append("%s:%d" % (os.path.basename(_wf), _n))
check("workflows: none pipes a downloaded script into a shell",
      _wf_files and not _wf_pipe, "files=%d piped=%r" % (len(_wf_files), _wf_pipe))

# ── every actions/checkout step drops the job token, unless its job pushes with it ──────────────
# actions/checkout persists the job token by default (since v6 in a $RUNNER_TEMP credentials file
# that .git/config pulls in with includeIf), where every later step in the job can run git with it
# or read it: the suites and their pip dependencies, fuzz targets, the Lighthouse panel, tools this
# repo downloads. Ten of the sixteen checkouts left it there although none of their jobs pushes,
# fetches or tags with it (Aikido 745329667-677). So: every checkout says `persist-credentials:
# false` under its `with:`. The one exemption is a job with a `git … push` in it, and even that
# must say `true` rather than lean on the default, so the intent is written down. The parse is
# text (no PyYAML here), and it must account for every `actions/checkout@` in the workflows, in
# both .yml and .yaml files, or it has read less than it claims.
def _wf_checkout_steps(text):
    """[(line, persist, job_pushes)] for each actions/checkout step in a workflow's text.

    persist is the step's `persist-credentials` input unquoted, "" when it is not set, or None
    when the step's `- ` line could not be found (a shape this parser does not know).
    """
    _lines = text.splitlines()

    def _code(_l):
        return bool(_l.strip()) and not _l.lstrip().startswith("#")

    def _ind(_l):
        return len(_l) - len(_l.lstrip(" "))

    _jobs = [_n for _n, _l in enumerate(_lines) if re.match(r"^jobs:\s*(#.*)?$", _l)]
    _heads = [_n for _n, _l in enumerate(_lines)
              if _jobs and _n > _jobs[0] and re.match(r"^  [A-Za-z_][\w-]*:\s*(#.*)?$", _l)]
    _out = []
    for _i, _l in enumerate(_lines):
        _m = re.match(r"^(\s*)(- )?uses:\s*[\"']?actions/checkout@", _l)
        if not _m:   # a comment line cannot match: `#` is not whitespace, `- ` or `uses:`
            continue
        # The step's keys sit at _key; its `- ` is this line, or the nearest code line above
        # that is indented less than the keys (a `- name:` first, `uses:` under it).
        _key = len(_m.group(1)) + (2 if _m.group(2) else 0)
        _s = _i
        if not _m.group(2):
            _s = _i - 1
            while _s >= 0 and (not _code(_lines[_s]) or _ind(_lines[_s]) >= _key):
                _s -= 1
        if _s < 0 or _ind(_lines[_s]) != _key - 2 or not _lines[_s].lstrip().startswith("- "):
            _out.append((_i + 1, None, False))
            continue
        _e = _s + 1
        while _e < len(_lines) and (not _code(_lines[_e]) or _ind(_lines[_e]) > _key - 2):
            _e += 1
        _with = [_n for _n in range(_s + 1, _e) if _code(_lines[_n]) and _ind(_lines[_n]) == _key
                 and re.match(r"^\s*with:\s*(#.*)?$", _lines[_n])]
        _val = ""
        if _with:
            _kids = []
            _n = _with[0] + 1
            while _n < _e and (not _code(_lines[_n]) or _ind(_lines[_n]) > _key):
                if _code(_lines[_n]):
                    _kids.append(_lines[_n])
                _n += 1
            # First-level inputs only: text inside a block-scalar input is not an input.
            for _k in _kids:
                _pc = re.match(r"^\s*persist-credentials:\s*(\S+?)\s*(#.*)?$", _k)
                if _pc and _ind(_k) == _ind(_kids[0]):
                    _val = _pc.group(1).strip("'\"")
        _hd = [_h for _h in _heads if _h < _i]
        _jb = _hd[-1] if _hd else 0
        _je = min([_h for _h in _heads if _h > _i] or [len(_lines)])
        _push = any(_code(_x) and re.search(r"\bgit\b[^#\n]*\bpush\b", _x)
                    for _x in _lines[_jb:_je])
        _out.append((_i + 1, _val, _push))
    return _out


def _wf_checkout_ok(persist, job_pushes):
    """False drops the token; only a job that pushes may keep it, and it must say so."""
    return persist == "false" or (persist == "true" and job_pushes)


_co_files = sorted(glob.glob(os.path.join(_root, ".github", "workflows", "*.yml"))
                   + glob.glob(os.path.join(_root, ".github", "workflows", "*.yaml")))
_co_seen = _co_raw = 0
_co_bad, _co_push = [], []
for _wf in _co_files:
    _co_text = open(_wf, encoding="utf-8").read()
    _co_raw += sum(1 for _l in _co_text.splitlines()
                   if "actions/checkout@" in _l and not _l.lstrip().startswith("#"))
    for _co_ln, _co_val, _co_pushes in _wf_checkout_steps(_co_text):
        _co_seen += 1
        _co_tag = "%s:%d" % (os.path.basename(_wf), _co_ln)
        if not _wf_checkout_ok(_co_val, _co_pushes):
            _co_bad.append("%s=%r" % (_co_tag, _co_val))
        elif _co_val == "true":
            _co_push.append(_co_tag)
check("workflows: every actions/checkout step sets persist-credentials: false, unless its job "
      "pushes with the token and says `true`",
      _co_seen > 0 and _co_seen == _co_raw and not _co_bad,
      "files=%d steps=%d of %d bad=%r kept-for-a-push=%r"
      % (len(_co_files), _co_seen, _co_raw, _co_bad, _co_push))
# The parser and the rule, on shapes the workflows do not all have today: a `- name:` above
# `uses:`; the input inside a block scalar (not an input); a sibling step's `with:`; a pushing job
# on the default (fails); a job whose only push is in a comment; a step it cannot place (counted,
# failing); a pushing job that says `true` (the one pass besides false); `true` quoted, no push.
_co_probe = _wf_checkout_steps(
    "on: push\njobs:\n  a:\n    steps:\n"
    "      - name: Checkout\n        uses: actions/checkout@x\n        with:\n"
    "          persist-credentials: false   # nothing here pushes\n"
    "      - uses: actions/checkout@x\n        with:\n          sparse-checkout: |\n"
    "            persist-credentials: false\n"
    "      - uses: actions/checkout@x\n"
    "      - uses: actions/setup-python@x\n        with:\n          persist-credentials: false\n"
    "  b:\n    steps:\n      - uses: actions/checkout@x\n      - run: git push origin HEAD\n"
    "  c:\n    steps:\n      - uses: actions/checkout@x\n      # then: git push origin HEAD\n"
    "  d:\n    steps:\n  uses: actions/checkout@x\n"
    "  e:\n    steps:\n      - uses: actions/checkout@x\n        with:\n"
    "          persist-credentials: true   # the step below pushes the tag\n"
    "      - run: git push origin v1\n"
    "  f:\n    steps:\n      - uses: actions/checkout@x\n        with:\n"
    "          persist-credentials: \"true\"\n")
_co_want = [(6, "false", False), (9, "", False), (13, "", False), (19, "", True),
            (23, "", False), (27, None, False), (30, "true", True), (36, "true", False)]
check("workflows: the checkout parser reads a named step's inputs and not a block scalar's text or "
      "a sibling step's, sees a push only outside comments, fails a step it cannot place, and "
      "passes only false, or true in a job that pushes",
      _co_probe == _co_want
      and [_wf_checkout_ok(_v, _p) for _ln, _v, _p in _co_probe]
      == [True, False, False, False, False, False, True, False], repr(_co_probe))
_ci_wf = open(os.path.join(_root, ".github", "workflows", "ci.yml"), encoding="utf-8").read()
_cov_job = _ci_wf[_ci_wf.index("\n  coverage:\n"):]
_cov_env = _cov_job[_cov_job.index("\n    env:\n"):]
_cov_env = _cov_env[:_cov_env.index("\n    steps:")]
check("workflows: the coverage job holds no Codacy token, and hands its report on as an artifact",
      "secrets.CODACY_PROJECT_TOKEN" not in _ci_wf and "CODACY_PROJECT_TOKEN:" not in _cov_env
      and "persist-credentials: false" in _cov_job[:_cov_job.index("actions/setup-python")]
      and re.search(r"uses: actions/upload-artifact@[0-9a-f]{40} # v\S+\n\s+with:\n\s+name: coverage\n"
                    r"(?:\s+#[^\n]*\n)*\s+retention-days: \d+\n"   # kept days, not the 90-day default
                    r"\s+path: \|\n\s+coverage\.xml\n", _cov_job) is not None,
      _cov_env[-200:])

# ── CODACY_PROJECT_TOKEN is read only by main's copy of codacy-coverage.yml ─────────────────────
# As a repository secret it was readable by a workflow on ANY branch pushed here, and the coverage
# job that uploaded with it ran the code under test. The upload is now a workflow_run job, which
# runs main's copy of its file with GITHUB_REF=main, in an environment restricted to main
# (the file's header has the settings) — so an environment is possible at all without refusing
# every pull request's upload. The report it uploads came from the tested code, so it is data:
# never executed, a DTD or entity declaration refused (the reporter's parser resolves entities a
# report declares), a fork's run never uploaded, and a push counted only when exactly main's.
_cc_raw = open(os.path.join(_root, ".github", "workflows", "codacy-coverage.yml"),
               encoding="utf-8").read()
_cc_code = "\n".join(_l for _l in _cc_raw.splitlines() if not _l.lstrip().startswith("#"))
_cc_job = _cc_code[_cc_code.index("\n  upload:\n"):]
# From `if:` to `runs-on:`, which every job has: a key between them going missing must fail the
# checks below by name, not end the suite with a ValueError.
_cc_if = " ".join(_r13d_window(_cc_job, "    if: >-", "\n    runs-on:").split())
_cc_env = _wf_step_env(_cc_raw, "Send coverage to Codacy")
check("codacy-coverage: runs on CI's completion, in the `codacy` environment (no deployment "
      "record), for this repository's push and pull-request runs only",
      re.search(r"\non:\n  workflow_run:\n    workflows: \[ \x22CI\x22 \]\n    types: \[ completed \]\n",
                _cc_code) is not None
      and "\n    environment:\n      name: ${{ github.event_name == 'workflow_run' && 'codacy' || '' }}\n"
          "      deployment: false\n" in _cc_job
      and "github.event.workflow_run.head_repository.full_name == github.repository" in _cc_if
      and "github.event.workflow_run.event == 'push' || "
          "github.event.workflow_run.event == 'pull_request'" in _cc_if, _cc_if)
check("codacy-coverage: the token is in the upload step's env and nowhere else; the job can read "
      "actions and nothing more, and checks out nothing",
      _cc_code.count("secrets.CODACY_PROJECT_TOKEN") == 1
      and _cc_env.get("CODACY_PROJECT_TOKEN") == "${{ secrets.CODACY_PROJECT_TOKEN }}"
      and re.search(r"\n    permissions:\n      actions: read(?:[ \t]+#[^\n]*)?\n    steps:", _cc_job)
      is not None
      and "actions/checkout" not in _cc_code
      and _cc_env.get("HEAD_SHA") == "${{ github.event.workflow_run.head_sha || github.sha }}"
      and _cc_env.get("HEAD_BRANCH") == "${{ github.event.workflow_run.head_branch }}"
      and "run-id: ${{ github.event.workflow_run.id || inputs.ci_run_id }}" in _cc_job
      and "sha256sum -c" in _cc_job, repr(_cc_env))
# The step's bash is run below with its env handed in by this test, so the wiring into it is
# proved only here: WR_EVENT decides whether the exact-main check runs at all (any other value and
# a push from `Main` uploads), REPORT_DIR must be where the download put the artifact, and the
# artifact must be the one CI's coverage job uploads, from the run that finished. None of this can
# be exercised before merge: a workflow_run job runs main's copy of its file.
_cc_dl_at = _cc_raw.find("- name: Download the coverage report CI made")
_cc_dl = _cc_raw[_cc_dl_at:_cc_raw.find("\n      - name: ", _cc_dl_at)] if _cc_dl_at >= 0 else ""
_cc_dl_with = dict(re.findall(r"^\s+([a-z][a-z-]*): (\S.*)$", _cc_dl[_cc_dl.find("with:"):], re.M))
# The `coverage` artifact is coverage-verdict's: it combines the coverage parts' measurements into the report.
_cc_up_name = re.search(r"uses: actions/upload-artifact@\S+[^\n]*\n\s+with:\n\s+name: (\S+)\n",
                        _ci_wf[_ci_wf.index("\n  coverage-verdict:\n"):])
check("codacy-coverage: the step reads the workflow_run's own event, and the report from where the "
      "download put CI's coverage artifact, from that run",
      _cc_env.get("WR_EVENT") == "${{ github.event.workflow_run.event }}"
      and "uses: actions/download-artifact@" in _cc_dl
      and _cc_up_name is not None and _cc_dl_with.get("name") == _cc_up_name.group(1)
      and _cc_dl_with.get("run-id") == "${{ github.event.workflow_run.id || inputs.ci_run_id }}"
      and _cc_dl_with.get("github-token") == "${{ github.token }}"
      and bool(_cc_env.get("REPORT_DIR")) and _cc_dl_with.get("path") == _cc_env.get("REPORT_DIR"),
      repr((_cc_env.get("WR_EVENT"), _cc_env.get("REPORT_DIR"), _cc_dl_with)))
# CI cancels a run when a newer push lands (cancel-in-progress), which is routine on a pull request,
# and a cancelled coverage job left no artifact: without these the upload failed on the download.
check("codacy-coverage: a cancelled or skipped CI run starts no upload",
      "github.event.workflow_run.conclusion != 'cancelled'" in _cc_if
      and "github.event.workflow_run.conclusion != 'skipped'" in _cc_if, _cc_if)
_cc_run = _wf_run_block(_cc_raw, "Send coverage to Codacy")
_cc_sb = _tempfile.mkdtemp(prefix="codacy-")
try:
    _cc_bin = os.path.join(_cc_sb, "bin")
    os.makedirs(_cc_bin)
    # curl writes a stand-in reporter where the step asked for the real one. It logs its argv,
    # keeps each report it is given (the file after -r, as $CC_LOG.<its name>), and fails the
    # upload of the language named in $CC_FAIL_LANG. sha256sum is waved through here (the pin is
    # checked above).
    _cc_fake = os.path.join(_cc_sb, "fake-reporter")
    with open(_cc_fake, "w") as _fh:
        _fh.write("#!/bin/sh\necho \x22REPORTER $*\x22 >> \x22$CC_LOG\x22\nprev=; lang=\n"
                  "for a in \x22$@\x22; do\n"
                  "  [ \x22$prev\x22 = -r ] && cp \x22$a\x22 \x22$CC_LOG.$(basename \x22$a\x22)\x22\n"
                  "  [ \x22$prev\x22 = -l ] && lang=\x22$a\x22\n  prev=\x22$a\x22\ndone\n"
                  "[ -n \x22$CC_FAIL_LANG\x22 ] && [ \x22$lang\x22 = \x22$CC_FAIL_LANG\x22 ] && exit 3\n"
                  "exit 0\n")
    with open(os.path.join(_cc_bin, "curl"), "w") as _fh:
        _fh.write("#!/bin/sh\nwhile [ $# -gt 0 ]; do case \x22$1\x22 in -o) o=\x22$2\x22; shift 2;; "
                  "*) shift;; esac; done\ncp \x22$CC_REPORTER\x22 \x22$o\x22\n")
    with open(os.path.join(_cc_bin, "sha256sum"), "w") as _fh:
        _fh.write("#!/bin/sh\ncat >/dev/null\n")
    for _f in ("curl", "sha256sum"):
        # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions -- a stand-in program in this test's temp dir
        os.chmod(os.path.join(_cc_bin, _f), 0o755)  # nosec B103 - a stand-in program in this test's temp dir
    # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions -- a stand-in program in this test's temp dir
    os.chmod(_cc_fake, 0o755)  # nosec B103 - a stand-in program in this test's temp dir
    _cc_sha = "c" * 40
    _cc_good = ('<?xml version="1.0" ?>\n<coverage version="7.6" line-rate="0.5">\n'
                '<sources><source>/home/runner/work/x/x</source></sources>\n<packages><package '
                'name="."><classes><class name="app.py" filename="panel/app.py"><lines>'
                '<line number="1" hits="1"/><line number="2" hits="0"/></lines></class>'
                '</classes></package></packages>\n</coverage>\n')
    _cc_dtd = ('<?xml version="1.0"?>\n<!DOCTYPE coverage [<!ENTITY x SYSTEM '
               '"file:///etc/hostname">]>\n<coverage line-rate="1"><sources><source>&x;</source>'
               '</sources></coverage>\n')
    _cc_n = [0]
    _cc_marker = [False]   # set: the artifact also holds docs-only.txt (see the docs-only cases)

    def _cc_case(report, event="push", branch="main", sha=_cc_sha, token="t0ken", link=False,
                 lcov=None, lcov_link=False, fail_lang=""):
        """Run the send step against a Python report and, when `lcov` is given, a JavaScript one.
        Returns (rc, reporter calls, Python report sent, output, RUNNER_TEMP, LCOV report sent)."""
        _cc_n[0] += 1
        _d = os.path.join(_cc_sb, "case%d" % _cc_n[0])
        _art, _rt = os.path.join(_d, "art"), os.path.join(_d, "rt")
        _jsart = os.path.join(_d, "jsart")
        os.makedirs(_art)
        os.makedirs(_rt)
        if _cc_marker[0]:
            # What ci.yml's coverage job leaves on a documentation-only pull request.
            with open(os.path.join(_art, "docs-only.txt"), "w") as _fh:
                _fh.write("documentation-only pull request, so nothing was measured\n")
        if lcov is not None:
            os.makedirs(_jsart)
            _jdst = os.path.join(_d if lcov_link else _jsart, "lcov.info")
            with open(_jdst, "wb") as _fh:
                _fh.write(lcov if isinstance(lcov, bytes) else lcov.encode())
            if lcov_link:
                os.symlink(_jdst, os.path.join(_jsart, "lcov.info"))
        if report is not None:
            # link: the artifact's coverage.xml is a symlink to a good report kept elsewhere.
            _dst = os.path.join(_d if link else _art, "coverage.xml")
            with open(_dst, "wb") as _fh:
                _fh.write(report if isinstance(report, bytes) else report.encode())
            if link:
                os.symlink(_dst, os.path.join(_art, "coverage.xml"))
        _log = os.path.join(_d, "log")
        _p = _sh_sub.run(["bash", "-c", _cc_run], capture_output=True, text=True, env=dict(
            os.environ, PATH=_cc_bin + os.pathsep + os.environ["PATH"], CC_LOG=_log,
            CODACY_PROJECT_TOKEN=token, HEAD_SHA=sha, HEAD_BRANCH=branch, WR_EVENT=event,
            REPORT_DIR=_art, JS_REPORT_DIR=_jsart, RUNNER_TEMP=_rt, VERSION="0", SHA256="0" * 64,
            CC_REPORTER=_cc_fake, CC_FAIL_LANG=fail_lang,
            TMPDIR=_d))   # the step's `cd "$(mktemp -d)"` lands here, not in /tmp for good

        def _read(path):
            return open(path).read() if os.path.exists(path) else ""
        return (_p.returncode, _read(_log), _read(_log + ".coverage-clean.xml"),
                _p.stdout + _p.stderr, _rt, _read(_log + ".lcov-clean.info"))

    # With no JavaScript artifact (a CI run whose js-coverage job failed): the Python report goes
    # up as a partial report, `final` completes the commit, and the step says the JS is missing.
    _c = _cc_case(_cc_good)
    check("codacy-coverage: a push to main uploads a re-written report for exactly that commit, "
          "partial then final (positive control)",
          _c[0] == 0 and _c[1] == ("REPORTER report --partial -l Python -r %s/coverage-clean.xml "
                                   "--commit-uuid %s\nREPORTER final --commit-uuid %s\n"
                                   % (_c[4], _cc_sha, _cc_sha))
          and 'filename="panel/app.py"' in _c[2] and 'hits="1"' in _c[2] and "<coverage" in _c[2]
          and "::warning::the CI run left no lcov.info" in _c[3] and not _c[5],
          repr(_c[:4]))
    _c = _cc_case(_cc_good, event="pull_request", branch="Main")
    check("codacy-coverage: ...a pull request uploads whatever its branch is called",
          _c[0] == 0 and _c[1].startswith("REPORTER report --partial -l Python -r "), repr(_c[:4]))
    _cc_skips = {"push Main": _cc_case(_cc_good, branch="Main"),
                 "push MAIN": _cc_case(_cc_good, branch="MAIN"),
                 "no token": _cc_case(_cc_good, token="")}
    check("codacy-coverage: a push whose branch is main only ignoring case, or a run with no token, "
          "uploads nothing and passes",
          all(_v[0] == 0 and not _v[1] for _v in _cc_skips.values())
          and "is not exactly main; nothing was uploaded" in _cc_skips["push Main"][3]
          and "No CODACY_PROJECT_TOKEN" in _cc_skips["no token"][3],
          repr({_k: _v[:4] for _k, _v in _cc_skips.items()}))
    _cc_refused = {
        "DTD": _cc_case(_cc_dtd),
        "DTD, UTF-16": _cc_case(_cc_dtd.replace('"1.0"?', '"1.0" encoding="UTF-16"?')
                                .encode("utf-16")),
        "not Cobertura": _cc_case('<?xml version="1.0"?>\n<report line-rate="1"/>\n'),
        "no report": _cc_case(None),
        "sha HEAD": _cc_case(_cc_good, sha="HEAD"),
        "sha + line": _cc_case(_cc_good, sha=_cc_sha + "\nx"),
    }
    check("codacy-coverage: a report declaring a DTD (in any encoding), not a coverage report, or "
          "missing, and a head_sha that is not one commit id, all stop before the reporter runs",
          all(_v[0] != 0 and not _v[1] for _v in _cc_refused.values())
          and "declares a DTD or an entity" in _cc_refused["DTD"][3]
          and "declares a DTD or an entity" in _cc_refused["DTD, UTF-16"][3]
          and "not a Cobertura report" in _cc_refused["not Cobertura"][3]
          and "is not a commit id" in _cc_refused["sha + line"][3],
          repr({_k: _v[:4] for _k, _v in _cc_refused.items()}))
    # ...and cases nothing but the step's own guards stop. The DTD cases above name an EXTERNAL
    # entity, which ElementTree refuses by itself ("undefined entity"), so they pass whether the
    # refusal stops the run or only prints. These parse cleanly without it: a DOCTYPE naming an
    # external DTD, and an internal entity. So does a report reached through a symlink, and a
    # <coverage> root with no line-rate (Clover's root is <coverage> too).
    _cc_decl = '<?xml version="1.0" ?>\n'
    _cc_only = {
        "external DTD": _cc_case(_cc_good.replace(
            _cc_decl, _cc_decl + '<!DOCTYPE coverage SYSTEM "http://127.0.0.1:9/c.dtd">\n')),
        "internal entity": _cc_case(_cc_good.replace(
            _cc_decl, _cc_decl + '<!DOCTYPE coverage [<!ENTITY r "0.5">]>\n').replace(
            'line-rate="0.5"', 'line-rate="&r;"')),
        "symlink": _cc_case(_cc_good, link=True),
        "no line-rate": _cc_case(_cc_good.replace(' line-rate="0.5"', '')),
    }
    check("codacy-coverage: a DTD that parses cleanly, a report reached through a symlink, or a "
          "<coverage> that is not Cobertura is refused by the step itself",
          _cc_decl in _cc_good and 'line-rate="0.5"' in _cc_good
          and all(_v[0] != 0 and not _v[1] for _v in _cc_only.values())
          and "declares a DTD or an entity" in _cc_only["external DTD"][3]
          and "declares a DTD or an entity" in _cc_only["internal entity"][3]
          and "holds no coverage.xml" in _cc_only["symlink"][3]
          and "not a Cobertura report" in _cc_only["no line-rate"][3],
          repr({_k: _v[:4] for _k, _v in _cc_only.items()}))
    # A documentation-only pull request measures nothing (ci.yml's scope step), and its coverage
    # artifact carries docs-only.txt instead of a report. That passes, uploading nothing, for a pull
    # request only: a push always measures, so a push with no report is still refused, and a report
    # beside the file is uploaded as any other.
    _cc_docs = {"pr, no marker": _cc_case(None, event="pull_request")}
    _cc_marker[0] = True
    try:
        _cc_docs.update({"pr, marker": _cc_case(None, event="pull_request"),
                         "push, marker": _cc_case(None),
                         "pr, report and marker": _cc_case(_cc_good, event="pull_request")})
    finally:
        _cc_marker[0] = False
    check("codacy-coverage: the marker of a pull request that changes nothing coverage measures passes with nothing uploaded; "
          "a push with it, or a pull request without it, and no report, is refused; a report beside "
          "it is uploaded",
          _cc_docs["pr, marker"][0] == 0 and not _cc_docs["pr, marker"][1]
          and "changes nothing coverage measures" in _cc_docs["pr, marker"][3]
          and all(_cc_docs[_k][0] != 0 and not _cc_docs[_k][1] and "holds no coverage.xml"
                  in _cc_docs[_k][3] for _k in ("push, marker", "pr, no marker"))
          and _cc_docs["pr, report and marker"][0] == 0
          and _cc_docs["pr, report and marker"][1].startswith("REPORTER report --partial -l Python"),
          repr({_k: _v[:4] for _k, _v in _cc_docs.items()}))

    # ── the JavaScript report: the js-coverage job's lcov.info ──────────────────────────────────
    # Sent beside the Python report with the reporter's partial/final flow. It is DATA from the
    # tested code, reaching the job that holds the token, so it gets the XML's treatment: every
    # line one of LCOV's records, every file panel/static/js/<name>.js, and what is sent is rebuilt from
    # the parsed numbers — which also keeps it from being XML, which the reporter would otherwise
    # hand to its XML parsers before its LCOV one.
    _cc_lcov = ("TN:\nSF:panel/static/js/panel.js\nFN:3,init\nFNDA:1,init\nFNF:1\nFNH:1\n"
                "DA:3,1\nDA:4,0\nDA:9,12,abcd==\nLF:3\nLH:2\nend_of_record\n"
                "TN:\nSF:panel/static/js/dashboard.js\nBRDA:5,0,0,1\nBRDA:5,0,1,-\nBRF:2\nBRH:1\n"
                "DA:5,2\nLF:1\nLH:1\nend_of_record\n")
    _c = _cc_case(_cc_good, lcov=_cc_lcov)
    check("codacy-coverage: with an lcov.info as well, both go up as partial reports — the "
          "JavaScript through the LCOV parser — and then one final (positive control)",
          _c[0] == 0 and _c[1] == (
              "REPORTER report --partial -l Python -r {rt}/coverage-clean.xml --commit-uuid {s}\n"
              "REPORTER report --partial -l Javascript --force-coverage-parser lcov -r "
              "{rt}/lcov-clean.info --commit-uuid {s}\nREPORTER final --commit-uuid {s}\n"
          ).format(rt=_c[4], s=_cc_sha)
          and "no lcov.info" not in _c[3] and 'filename="panel/app.py"' in _c[2],
          repr(_c[:4]))
    check("codacy-coverage: ...and the LCOV sent is rebuilt from its numbers (SF, DA, LF, LH), "
          "nothing else it carried",
          _c[5] == ("SF:panel/static/js/dashboard.js\nDA:5,2\nLF:1\nLH:1\nend_of_record\n"
                    "SF:panel/static/js/panel.js\nDA:3,1\nDA:4,0\nDA:9,12\nLF:3\nLH:2\nend_of_record\n"),
          repr(_c[5]))

    def _cc_lc(*bodies):
        """One record per body, each about a different panel/static/js file."""
        return "".join("TN:\nSF:panel/static/js/f%d.js\n%s\nend_of_record\n" % (_i, _b)
                       for _i, _b in enumerate(bodies))

    _cc_js_bad = {
        "path traversal": (_cc_lcov.replace("panel/static/js/panel.js", "panel/static/js/../../app.py"),
                           "is not panel/static/js/<name>.js"),
        "absolute path": (_cc_lcov.replace("panel/static/js/panel.js", "/etc/passwd"),
                          "is not panel/static/js/<name>.js"),
        "subdirectory": (_cc_lcov.replace("panel/static/js/panel.js", "panel/static/js/sub/panel.js"),
                         "is not panel/static/js/<name>.js"),
        "vendor file": (_cc_lcov.replace("panel/static/js/panel.js", "panel/static/vendor/x/panel.js"),
                        "is not panel/static/js/<name>.js"),
        "not a .js file": (_cc_lcov.replace("panel/static/js/panel.js", "panel/static/js/panel.py"),
                           "is not panel/static/js/<name>.js"),
        "an XML document": ('<?xml version="1.0"?>\n<!DOCTYPE c [<!ENTITY x SYSTEM '
                            '"file:///etc/hostname">]>\n<coverage line-rate="1">&x;</coverage>\n',
                            "is not an LCOV record"),
        "an unknown record": (_cc_lc("DA:1,1\nXX:1"), "is not an LCOV record"),
        "a malformed DA": (_cc_lc("DA:one,1"), "malformed DA"),
        "a malformed FN": (_cc_lc("FN:x,init\nDA:1,1"), "malformed FN"),
        "line 0": (_cc_lc("DA:0,1"), "or a line 0"),
        "a line twice": (_cc_lc("DA:1,1\nDA:1,2"), "twice, or a line 0"),
        "a file twice": (_cc_lcov + _cc_lcov, "names panel/static/js/panel.js twice"),
        "a record outside a file": ("DA:1,1\n" + _cc_lc("DA:2,1"), "outside any file"),
        "a record inside another": ("SF:panel/static/js/a.js\n" + _cc_lc("DA:1,1"), "inside another"),
        "no end": ("SF:panel/static/js/a.js\nDA:1,1\n", "ends inside a record"),
        "a stray end": ("end_of_record\n" + _cc_lc("DA:1,1"), "never began"),
        "no file": ("TN:\n", "holds no line of any file"),
        "files with no lines": (_cc_lc("LF:0\nLH:0"), "holds no line of any file"),
        "a carriage return": (_cc_lc("DA:1,1\r"), "control character"),
        "a NUL": (_cc_lc("DA:1,1") + "\x00", "control character"),
        "non-ASCII": (_cc_lc("DA:1,1").replace("TN:", "TN:café", 1).encode("utf-8"),
                      "is not plain ASCII text"),
        "over 16 MB": (_cc_lc("DA:1,1") + "TN:\n" * (4 * 1024 * 1024 + 1),
                       "is larger than 16 MB"),
    }
    _cc_js_refused = {_k: _cc_case(_cc_good, lcov=_v[0]) for _k, _v in _cc_js_bad.items()}
    _cc_js_refused["a symlink"] = _cc_case(_cc_good, lcov=_cc_lcov, lcov_link=True)
    _cc_js_missed = sorted(
        _k for _k, _v in _cc_js_refused.items()
        if not (_v[0] != 0 and not _v[1] and not _v[5]
                and (_cc_js_bad[_k][1] if _k in _cc_js_bad else "no regular lcov.info") in _v[3]))
    check("codacy-coverage: an lcov.info with a path outside panel/static/js/<name>.js, a record LCOV "
          "does not have, a malformed or repeated one, control characters, non-ASCII, XML, no "
          "lines at all, over 16 MB, or reached through a symlink stops BOTH uploads, and says why",
          len(_cc_js_refused) == len(_cc_js_bad) + 1 and not _cc_js_missed,
          repr({_k: _cc_js_refused[_k][:4] for _k in _cc_js_missed[:4]}))
    _c = _cc_case(_cc_good, lcov=_cc_lcov, fail_lang="Javascript")
    check("codacy-coverage: a JavaScript upload the reporter fails still sends final (or the Python "
          "report that went up is never processed), and fails the job",
          _c[0] != 0 and _c[1].count("REPORTER ") == 3
          and _c[1].endswith("REPORTER final --commit-uuid %s\n" % _cc_sha)
          and "the JavaScript report was not accepted" in _c[3], repr(_c[:4]))
    _c = _cc_case(_cc_good, lcov=_cc_lcov, fail_lang="Python")
    check("codacy-coverage: ...while a Python upload the reporter fails stops the step there",
          _c[0] != 0 and _c[1].count("REPORTER ") == 1, repr(_c[:4]))
finally:
    _shutil.rmtree(_cc_sb, ignore_errors=True)

# ── .prospector.yaml switches off pydocstyle's D213, and nothing else ────────────────────────────
# Codacy's Prospector reported every multi-line docstring as D213 ("summary should start at the
# second line"), the mirror image of D212, which this codebase follows. The profile disables D213
# by name on top of Prospector's default profile — what Codacy ran with no profile at all — and its
# two `run:` lines are Codacy's default tool choice, so that Codacy's "Configuration file" toggle
# changes nothing if flipped (the file's header has the evidence). The shape is pinned exactly: a
# second code in `disable`, a changed strictness or a dropped `inherits` would switch off rules
# Codacy enables, silently, on every file. Read as text: PyYAML is not a dependency of this suite.
_pz_path = os.path.join(_root, ".prospector.yaml")
_pz_body = ([_l.rstrip() for _l in open(_pz_path, encoding="utf-8").read().splitlines()
             if _l.strip() and not _l.lstrip().startswith("#")] if os.path.isfile(_pz_path) else None)
check("prospector: .prospector.yaml inherits Prospector's defaults, keeps Codacy's default tools "
      "and disables D213 and nothing else",
      _pz_body == ["inherits:", "  - default", "pylint:", "  run: false",
                   "pydocstyle:", "  run: true", "  disable:", "    - D213"], repr(_pz_body))
# Prospector loads the FIRST profile it finds at the root, and four .landscape names come before
# .prospector.yaml (prospector/profiles/__init__.py, AUTO_LOADED_PROFILES): any of them, or a
# .prospector/ or prospector/ directory holding one, would replace this file without a word.
_pz_shadow = [_n for _n in (".landscape.yml", ".landscape.yaml", "landscape.yml", "landscape.yaml",
                            ".prospector.yml", "prospector.yaml", "prospector.yml",
                            os.path.join("prospector", ".prospector.yaml"),
                            os.path.join("prospector", ".prospector.yml"),
                            os.path.join("prospector", "prospector.yaml"),
                            os.path.join("prospector", "prospector.yml"),
                            os.path.join(".prospector", ".prospector.yaml"),
                            os.path.join(".prospector", ".prospector.yml"),
                            os.path.join(".prospector", "prospector.yaml"),
                            os.path.join(".prospector", "prospector.yml"))
              if os.path.exists(os.path.join(_root, _n))]
check("prospector: no other profile at the root shadows .prospector.yaml", not _pz_shadow,
      repr(_pz_shadow))
# The JavaScript artifact the step reads is the one CI's js-coverage-verdict job uploads (the parts'
# reports added into one), from the run
# that finished, into the directory the step reads; and its absence is not the Python report's
# failure: only that download may fail without stopping the job.
_cc_jsdl_at = _cc_raw.find("- name: Download the JavaScript coverage report CI made")
_cc_jsdl = (_cc_raw[_cc_jsdl_at:_cc_raw.find("\n      - name: ", _cc_jsdl_at)]
            if _cc_jsdl_at >= 0 else "")
_cc_jsdl_with = dict(re.findall(r"^\s+([a-z][a-z-]*): (\S.*)$", _cc_jsdl[_cc_jsdl.find("with:"):],
                                re.M))
_js_job_at = _ci_wf.find("\n  js-coverage-verdict:\n")
_js_job = _ci_wf[_js_job_at:] if _js_job_at >= 0 else ""
_js_job = _js_job[:re.search(r"\n  [a-z][a-z0-9_-]*:\n", _js_job[1:]).start() + 1] if re.search(
    r"\n  [a-z][a-z0-9_-]*:\n", _js_job[1:]) else _js_job
_js_up = re.search(r"uses: actions/upload-artifact@[0-9a-f]{40} # v\S+\n\s+with:\n\s+name: (\S+)\n"
                   r"(?:\s+#[^\n]*\n)*\s+retention-days: \d+\n"   # kept days, not the 90-day default
                   r"\s+path: \|\n((?:\s+\S+\n)+)", _js_job)
_cc_dl_uses = re.findall(r"uses: (actions/download-artifact@[0-9a-f]{40})", _cc_raw)
check("codacy-coverage: the JavaScript report is CI's js-coverage artifact, from the run that "
      "finished, downloaded where the step reads it; only that download may fail",
      _js_up is not None and _cc_jsdl_with.get("name") == _js_up.group(1) == "js-coverage"
      and "lcov.info" in _js_up.group(2).split()
      and _cc_jsdl_with.get("run-id") == "${{ github.event.workflow_run.id || inputs.ci_run_id }}"
      and _cc_jsdl_with.get("github-token") == "${{ github.token }}"
      and bool(_cc_env.get("JS_REPORT_DIR")) and _cc_jsdl_with.get("path") == _cc_env["JS_REPORT_DIR"]
      and "\n        continue-on-error: true\n" in _cc_jsdl
      and _cc_code.count("continue-on-error") == 1
      and len(_cc_dl_uses) == 2 and len(set(_cc_dl_uses)) == 1,
      repr((_cc_jsdl_with, _js_up and _js_up.groups(), _cc_dl_uses)))

# ── deleting a host says what stays on it, and the install guide's removal commands do what they say
# The delete forgets a host and never connects to it, so the gamedig tree, its links and the weekly
# root cron stay on that host; the confirmation did not say so. It does now, and docs/install.md's
# "Removing a host" lists them with commands to remove them. Those paths must be the ones the code
# installs to, and the commands are run here against a fixture root: they take the panel's tree,
# cron, log and links, and leave a gamedig link that points anywhere else, and a directory that
# still holds something (a panel host's helper) — the sudo rm -rf the docs hand out is tested.
_rh_js = open(os.path.join(_root, "panel", "static", "js", "manage_remotes.js"), encoding="utf-8").read()
# find(), not index(): a renamed function or heading must fail the checks below by name.
_rh_fn = _rh_js[_rh_js.find("function removeRemote(btn){"):] if "function removeRemote(btn){" in _rh_js else ""
_rh_fn = _rh_fn[:_rh_fn.find("\n}\n")]
_rh_note = ("Nothing on the host itself is changed: its game servers, their add-ons (B3, IW4MAdmin) and its websites "
            "keep running, and the gamedig tool and weekly cron the panel installed there stay. Its websites stay "
            "online but get no more updates or bans from the panel, which also forgets their database passwords: "
            "delete them on the Websites page first if they should stop. Remove add-ons on the "
            "Add-ons tab of each server first if they should stop. The “Removing a host” section of the install "
            "guide (docs/install.md) says how to remove the rest.")
_rh_readme = open(os.path.join(_root, "docs", "install.md"), encoding="utf-8").read()
_rh_sec = (_rh_readme[_rh_readme.find("\n### Removing a host\n"):]
           if "\n### Removing a host\n" in _rh_readme else "")
_rh_sec = _rh_sec[:_rh_sec.find("\n## ", 1)] if "\n## " in _rh_sec[1:] else _rh_sec
_rh_cron = _privmod.WRITE_TARGETS["node-tools-cron"][0]
check("delete host: the confirmation says what stays on the host, in its own translatable sentence",
      "'" + _rh_note + "'" in _rh_fn and "(docs/install.md)" in _rh_note
      and all(_rh_note in json.load(open(os.path.join(_root, "panel", "translations", _lg, "actions.json"),
                                         encoding="utf-8")) for _lg in ("es", "fr")), _rh_fn[:400])
check("delete host: docs/install.md's 'Removing a host' names the paths the code installs to",
      "`%s`" % _privmod.GAMEDIG_DIR in _rh_sec and "`%s`" % _rh_cron in _rh_sec
      and "`/usr/local/bin/gamedig`" in _rh_sec and "`/usr/bin/gamedig`" in _rh_sec
      and "/var/log/lgsm-node-tools.log" in _sm_hosts._NODE_TOOLS_CRON
      and "`/var/log/lgsm-node-tools.log`" in _rh_sec, _rh_sec[:300])
_rh_secmd = open(os.path.join(_root, ".github", "SECURITY.md"), encoding="utf-8").read()
_rh_secmd = _rh_secmd[_rh_secmd.find("\n### Deleting a host\n"):] if "\n### Deleting a host\n" in _rh_secmd else ""
_rh_secmd = _rh_secmd[:_rh_secmd.find("\n### ", 1)]
check("delete host: both lists of what stays on a forgotten host name its add-ons, the leftover that keeps "
      "running as the game account (docs/install.md says how to stop them; SECURITY.md where)",
      "add-ons (B3, IW4MAdmin)" in _rh_sec and "`podman system reset`" in _rh_sec
      and "loginctl disable-linger" in _rh_sec and "add-ons (B3, IW4MAdmin)" in _rh_secmd
      and "Add-ons tab" in _rh_secmd, repr((_rh_sec[:200], _rh_secmd[:200])))
# The add-on routes that ask for the password (step_up_needed() in the view): the security page's step-up list
# and the manage_addons row name each one's action, so a route that starts to ask is a doc change too. Every
# panel/routes/addons*.py, read as code (review 1123: only addons.py was read, so B3's unban/kick/warn route
# asked with no doc naming it). A route's action is its path's last word: "<action>" for the generic route,
# "(list)" for the bare /addons one; stacked routes each name theirs.
# Review 1124: a view asks by a bare `step_up_needed()`, by `account_guard.step_up_needed()`, or by the
# `@step_up_required` / `@step_up_required_to_change` decorators, and an /addons route can live in any
# routes module (addon_web.py holds one), so every form is counted in every module.
_RH_STEP_UP_DECOS = ("step_up_required", "step_up_required_to_change")


def _rh_route_paths(fn):
    """The paths of a view's `@app.route(...)` decorators."""
    return [d.args[0].value for d in fn.decorator_list if isinstance(d, _ast.Call) and getattr(d.func, "attr", "") == "route"
            and d.args and isinstance(d.args[0], _ast.Constant)]


def _rh_name(node):
    """The last name of a Name or Attribute node (`step_up_needed` for `account_guard.step_up_needed`), or ""."""
    return getattr(node, "id", "") or getattr(node, "attr", "")


def _rh_step_ups(node):
    """How many times `node` asks for the password: step_up_needed() calls plus step-up decorators."""
    calls = sum(1 for c in _ast.walk(node) if isinstance(c, _ast.Call) and _rh_name(c.func) == "step_up_needed")
    decos = sum(1 for f in _ast.walk(node) if isinstance(f, (_ast.FunctionDef, _ast.AsyncFunctionDef))
                for d in f.decorator_list if _rh_name(d.func if isinstance(d, _ast.Call) else d) in _RH_STEP_UP_DECOS)
    return calls + decos


def _rh_addon_blocks(tree):
    """(action, asks) for each /addons route path of each view in `tree`."""
    return [(re.sub(r"^.*/addons$", "(list)", _pth).rsplit("/", 1)[-1], _rh_step_ups(_fn))
            for _fn in _ast.walk(tree) if isinstance(_fn, (_ast.FunctionDef, _ast.AsyncFunctionDef))
            for _pth in _rh_route_paths(_fn) if "/addons" in _pth]


_rh_blocks, _rh_su_total, _rh_su_in_routes = [], 0, 0
for _rh_f in sorted(glob.glob(os.path.join(_root, "panel", "routes", "*.py"))):
    _rh_tree = _ast.parse(open(_rh_f, encoding="utf-8").read())
    _rh_blocks += _rh_addon_blocks(_rh_tree)
    if os.path.basename(_rh_f).startswith("addons"):
        _rh_su_total += _rh_step_ups(_rh_tree)
        _rh_su_in_routes += sum(_rh_step_ups(_fn) for _fn in _ast.walk(_rh_tree)
                                if isinstance(_fn, (_ast.FunctionDef, _ast.AsyncFunctionDef)) and _rh_route_paths(_fn))
_rh_su_acts = sorted({a for a, n in _rh_blocks if n})
check("docs: (premise) every step_up_needed() call in routes/addons*.py was read inside one of its routes",
      len(_rh_blocks) >= 12 and _rh_su_total > 0 and _rh_su_total == _rh_su_in_routes, repr(sorted(_rh_blocks)))
_rh_ctl_src = ("@bp.route('/addons/a/x', methods=['POST'])\n@step_up_required\ndef a(): pass\n"
               "@bp.route('/addons/b/y', methods=['POST'])\n@account_guard.step_up_required_to_change\ndef b(): pass\n"
               "@bp.route('/addons/c/z', methods=['POST'])\ndef c():\n    if account_guard.step_up_needed(): pass\n"
               "@bp.route('/addons/d/w', methods=['POST'])\ndef d(): pass\n")
check("docs: (control) a view asks by either decorator or by an attribute step_up_needed() call; one that "
      "does none does not", sorted(_rh_addon_blocks(_ast.parse(_rh_ctl_src))) == [("w", 0), ("x", 1), ("y", 1), ("z", 1)],
      repr(_rh_addon_blocks(_ast.parse(_rh_ctl_src))))
# {action: (words in the security page's step-up list, words in the manage_addons row, the list's clause that holds them)}
_rh_words = {"install": ("installing", "install", "an add-on"), "update": ("updating", "update", "an add-on"),
             "settings": ("changing the settings of", "change their settings", "an add-on"),
             "remove": ("removing", "remove", "an add-on"), "unban": ("unbanning", "unbanning", "through B3"),
             "kick": ("kicking", "kicking", "through B3"), "warn": ("warning", "warning", "through B3")}


def _rh_has_words(words, text):
    """Whether `words` stand in `text` as whole words (a substring test found "install" in "installs")."""
    return re.search(r"(?<![\w-])%s(?![\w-])" % re.escape(words), text) is not None


def _rh_clause(marker):
    """The clause of the security page's step-up list (between semicolons) that holds `marker`, or ""."""
    return next((c for c in _rh_sf.split(";") if marker in c), "")


_rh_sf = open(os.path.join(_root, "docs", "security-features.md"), encoding="utf-8").read()
_rh_sf = _rh_sf[_rh_sf.find("High-risk actions ask for the password again"):]
_rh_sf = _rh_sf[:_rh_sf.find("\n")]
_rh_perm = [ln for ln in open(os.path.join(_root, "docs", "permissions.md"), encoding="utf-8").read().splitlines()
            if ln.startswith("| `manage_addons` |")]
check("docs: each add-on action that asks for the password (install, update, settings, remove; B3's unban, kick "
      "and warn) is in the security page's step-up list and in the manage_addons permission row",
      _rh_su_acts == ["install", "kick", "remove", "settings", "unban", "update", "warn"] and _rh_perm
      and all(_rh_has_words(_rh_words[a][0], _rh_clause(_rh_words[a][2])) for a in _rh_su_acts)
      and all(_rh_has_words(_rh_words[a][1], _rh_perm[0]) for a in _rh_su_acts), repr((_rh_su_acts, _rh_perm)))
check("docs: (control) an action is found as whole words: \"install\" is not in \"installs Podman\"",
      not _rh_has_words("install", "update, start and remove them. Installing the first installs Podman")
      and _rh_has_words("install", "install, update"), "")
_rh_cmd = re.search(r"```bash\n(.*?)```", _rh_sec, re.S)
_rh_sb = _tempfile.mkdtemp(prefix="rmhost-")


def _rh_code(cmd):
    r"""The shell text without its comments: a `#` that starts a word, outside quotes, to the line's end.

    A backslash escapes the next character outside single quotes (so `\"` closes no double quote),
    and `$'...'` is a quote that `\'` does not end: read without either, the rest of a line after
    `"a\" # "` was dropped as a comment and a command on it went unjudged.
    """
    out, quote, i = [], None, 0
    while i < len(cmd):
        # After an unescaped blank only: `a\ #` is one word `a #`, and bash runs the rest of the line.
        if quote is None and cmd[i] == "#" and (not out or out[-1] in (" ", "\t", "\n", ";", "&", "|", "(")):
            i = cmd.find("\n", i) if "\n" in cmd[i:] else len(cmd)
            continue
        piece, quote = _rh_step(cmd, i, quote)
        out.append(piece)
        i += len(piece)
    return "".join(out)


def _rh_step(cmd, i, quote):
    r"""The next piece of shell text at `i` (an escaped pair, `$'` or one character), and the quote open after it."""
    c = cmd[i]
    if c == "\\" and quote != "'" and i + 1 < len(cmd):
        return cmd[i:i + 2], quote
    if quote is None:
        if cmd.startswith("$'", i):
            return "$'", "$'"
        return c, (c if c in "'\"" else None)
    return c, (None if c == quote[-1] else quote)


def _rh_unsafe(cmd, root):
    """List what in the rewritten doc block could reach past the sandbox `root` (nothing runs if any).

    An absolute path outside it once `..` is resolved (bar a `>/dev/null` redirect), a path that
    starts at an expansion (`$X/etc`), any `${...}` (its default, `${X:-/opt/x}`, is a path the
    rewrite never sees), a relative climb (`cd`, `..`), the home folder, or a word that runs other
    text. A path ends at a redirect, a brace or a comma too (`/sb/x>/opt/y`, `{/sb/a,/opt/b}`).
    Comments are dropped as the shell drops them (a quoted `#` is no comment).
    """
    code = _rh_code(cmd)
    bad = [m.group(0) for m in re.finditer(r"(?<![\w.$~])/[^\s\"';|&)<>{},]*", code)
           if not _os_path_inside(m.group(0), root)
           and not (m.group(0) == "/dev/null" and code[max(m.start() - 1, 0)] == ">")]
    return bad + _rh_escapes(cmd) + re.findall(
        r"~|\$HOME\b|\$\{|\b(?:eval|exec|source|cd|pushd)\b|\$\w+/|(?<![\w.])\.\.(?=/|\s|$|;)"
        # Text that builds a path the rewrite never sees (review 1123): an ANSI-C `$'\x2f…'`, a command
        # substitution other than the doc's own `$(readlink "$l")`, a backtick, or a quote glued to a path
        # piece (`/sb/a/.''./.''./etc` is `..` to bash).
        r"|\$'|\$\((?!readlink \"\$l\"\))|`|[/.]['\"]|['\"][/.]"
        # ...and (review 1124) any variable but the doc's own loop `$l` (`$BASH`, `$SHELL` are absolute
        # paths bash sets), printf (`printf -v X '\x2fopt'` builds one), a `.` word (sources a file, or names
        # the cwd), a process substitution, and a glob touching a dot (`.*.` globs to `..` without globskipdots).
        r"|\$(?!l\b)[A-Za-z_]\w*|\bprintf\b|(?<![^\s;&|(])\.(?=[\s;&|)]|$)|[<>]\(|\.[*?\[]|[*?\]]\.", code)


def _rh_escapes(cmd):
    r"""Each backslash escape outside single quotes: `\.\.` is `..` and `\/` a slash to bash, never to the rewrite."""
    out, quote, i = [], None, 0
    while i < len(cmd):
        piece, quote = _rh_step(cmd, i, quote)
        out += [piece] if len(piece) == 2 and piece[0] == "\\" else []
        i += len(piece)
    return out


def _os_path_inside(p, root):
    """Whether absolute path `p`, with its `..` resolved, is under `root`."""
    return os.path.normpath(p).startswith(root.rstrip("/") + "/")


try:
    # The block runs with a PATH holding only rm, rmdir and readlink, and is refused outright if anything
    # in it reaches past the sandbox: a line added to the doc (`sudo tailscale logout`, a path under /opt)
    # would otherwise run for real, as root on CI.
    _rh_bin = os.path.join(_rh_sb, "bin")
    os.makedirs(_rh_bin)
    for _rh_tool in ("rm", "rmdir", "readlink"):
        os.symlink(_shutil.which(_rh_tool) or "/bin/false", os.path.join(_rh_bin, _rh_tool))

    def _rh_run(extra_in_lib=False):
        _r = os.path.join(_rh_sb, "root%d" % int(extra_in_lib))
        _tree = _r + _privmod.GAMEDIG_DIR
        os.makedirs(os.path.join(_tree, "node_modules", ".bin"))
        open(os.path.join(_tree, "node_modules", ".bin", "gamedig"), "w").close()
        for _d in ("/etc/cron.d", "/var/log", "/usr/local/bin", "/usr/bin", "/opt/own"):
            os.makedirs(_r + _d, exist_ok=True)
        for _f in (_rh_cron, "/var/log/lgsm-node-tools.log", "/opt/own/gamedig"):
            open(_r + _f, "w").close()
        os.symlink(_tree + "/node_modules/.bin/gamedig", _r + "/usr/local/bin/gamedig")
        os.symlink(_r + "/opt/own/gamedig", _r + "/usr/bin/gamedig")     # the operator's own
        if extra_in_lib:
            open(_r + os.path.dirname(_privmod.GAMEDIG_DIR) + "/panel.conf", "w").close()
        _cmd = _rh_cmd.group(1) if _rh_cmd else "exit 97\n"
        for _pre in ("/usr/local/", "/usr/bin/", "/etc/", "/var/log/"):
            _cmd = re.sub(r"(?<![\w./])" + re.escape(_pre), _r + _pre, _cmd)
        _bad = _rh_unsafe(_cmd, _r)
        if _bad:
            return _r, NS(returncode=98, stderr="not run, it reaches past the sandbox: %s" % _bad)
        os.makedirs(_r + "/work", exist_ok=True)     # its own cwd: never the checkout's
        _p = _sh_sub.run([_shutil.which("bash") or "/bin/bash", "-c", "set -uo pipefail\nsudo() { \x22$@\x22; }\n" + _cmd],
                         capture_output=True, text=True, check=False, cwd=_r + "/work",
                         env={"PATH": _rh_bin, "HOME": _rh_sb, "LC_ALL": "C"})
        return _r, _p

    _r, _p = _rh_run()
    check("delete host: docs/install.md's removal commands take the panel's gamedig tree, cron, log and "
          "link, and leave a gamedig that is not the panel's",
          _rh_cmd is not None and _p.returncode == 0
          and not os.path.lexists(_r + _privmod.GAMEDIG_DIR) and not os.path.lexists(_r + _rh_cron)
          and not os.path.lexists(_r + "/var/log/lgsm-node-tools.log")
          and not os.path.lexists(_r + "/usr/local/bin/gamedig")
          and os.path.islink(_r + "/usr/bin/gamedig") and os.path.exists(_r + "/opt/own/gamedig")
          and not os.path.lexists(_r + os.path.dirname(_privmod.GAMEDIG_DIR)),
          "rc=%s err=%r" % (_p.returncode, _p.stderr[-300:]))
    _r, _p = _rh_run(extra_in_lib=True)
    check("delete host: ...and keep the directory above the tree when anything else is in it",
          _p.returncode == 0 and not os.path.lexists(_r + _privmod.GAMEDIG_DIR)
          and os.path.exists(_r + os.path.dirname(_privmod.GAMEDIG_DIR) + "/panel.conf"),
          "rc=%s err=%r" % (_p.returncode, _p.stderr[-300:]))
    check("delete host: (control) a doc line reaching past the sandbox is refused before anything runs",
          [_rh_unsafe(_c, "/sb") for _c in ("sudo rm -rf /opt/x\n", "rm -f ~/.bashrc\n", "rm -f $HOME/x\n",
                                             "eval \"$x\"\n", "rm -f /sb/etc/x 2>/dev/null  # /root/y\n")]
          == [["/opt/x"], ["~"], ["$HOME"], ["eval", "$x"], []]
          and all(_rh_unsafe(_c, "/sb") for _c in ("X=; sudo rm -rf $X/etc/x\n", "rm -rf /sb/usr/../../etc/x\n",
                                                    "echo \"n #1\"; sudo rm -rf /opt/x\n", "cd ../..; rm -rf etc/x\n",
                                                    "rm -rf ../../etc/x\n")), "")
    # ...and the shapes that once passed: a `${...}` default, a brace list, a path glued to a
    # redirect, an escaped quote before a `#`, a $'...' quote, and /dev/null as a target of rm.
    _rh_ctl34 = [_rh_unsafe(_c, "/sb") for _c in (
        "sudo rm -rf \"${X:-/opt/x}\"\n", "sudo rm -rf ${X-/etc/x}\n", "rm -rf {/sb/a,/opt/b}\n",
        "rm -f /sb/x>/opt/y\n", "echo \"a\\\" # \"; sudo rm -rf /opt/x\n", "echo $'a\\' # '; sudo rm -rf /opt/x\n",
        "sudo rm -f /dev/null\n",
        # ...and the review-1123 shapes: an escaped blank before `#`, quotes and escapes that make `..`, an
        # ANSI-C slash, a printf'd path in a substitution or backticks.
        "echo a\\ # ; sudo rm -rf /opt/x\n", "rm -rf /sb/a/.''./.''./etc\n", "X=\\.\\.; rm -rf /sb/$X\\/$X\\/etc\n",
        "rm -rf $'\\x2fopt'\n", "rm -rf \"$(printf '\\x2fopt')\"\n", "rm -rf `printf /opt`\n",
        "rm -rf $(cat list)\n", "rm -rf $'list'\n",
        # ...and the review-1124 shapes: printf building a path, bash's own absolute variables, a glob that
        # makes `..`, a file sourced with `.`, and a process substitution.
        "printf -v X '\\x2fopt'; sudo rm -rf \"$X\"\n", "sudo rm -rf $BASH\n", "sudo rm -rf \"$SHELL\"\n",
        "rm -rf /sb/usr/local/.*./.*./.*./etc\n", "printf 'rm -rf \\x2fopt\\n' > f; . f\n", "cat <(echo x)\n",
        "rm -f /sb/a >/dev/null 2>&1\n", "echo 'a\\' # '; rm -rf /sb/b\n",
        "case \"$(readlink \"$l\")\" in /sb/g/*) rm -f \"$l\" ;; esac\n")]
    check("delete host: (control) ...a ${...} default, a brace list, a path glued to a redirect, a quote ended "
          "past an escaped one, and /dev/null as rm's own operand are refused; a >/dev/null redirect is not",
          [bool(_b) for _b in _rh_ctl34] == [True] * 21 + [False] * 3
          and "; sudo rm" in _rh_code("echo a\\ # ; sudo rm\n"), repr(_rh_ctl34))
finally:
    _shutil.rmtree(_rh_sb, ignore_errors=True)

# ── the Bandit job holds security-events: write, so its tools are hash-pinned and no token persists ──
# It ran `pip install bandit bandit-sarif-formatter` — whatever PyPI had newest — in a job whose
# token can write the code-scanning alert state that codeql-alerts.yml and codeql.yml's PR gate
# read as the truth, with that token left in .git/config by checkout. Every requirement in the
# pin file must be `name==version` with at least one hash, and the job must install that file,
# with --require-hashes and wheels only, and nothing else.
_bd_path = os.path.join(_root, ".github", "ci-requirements", "bandit.txt")
_bd_entries = [" ".join(_e.split()) for _e in re.sub(r"\\\n", " ", "\n".join(
    _l for _l in open(_bd_path, encoding="utf-8").read().splitlines()
    if not _l.lstrip().startswith("#"))).splitlines() if _e.strip()]
_bd_bad = [_e for _e in _bd_entries
           if not re.fullmatch(r"[A-Za-z0-9._-]+==[0-9][A-Za-z0-9.]*"
                               r"( ; python_version >= \x223\.[0-9]+\x22)?( --hash=sha256:[0-9a-f]{64})+",
                               _e)]
check("workflows: every Bandit tool is pinned to one version and a hash",
      any(_e.startswith("bandit==") for _e in _bd_entries) and not _bd_bad,
      "entries=%d bad=%r" % (len(_bd_entries), _bd_bad[:3]))
_sc_wf = open(os.path.join(_root, ".github", "workflows", "security-code.yml"), encoding="utf-8").read()
_bd_job = _sc_wf[_sc_wf.index("\n  sast-bandit:\n"):_sc_wf.index("\n  sast-semgrep:\n")]
_bd_code = "\n".join(_l for _l in _bd_job.splitlines() if not _l.lstrip().startswith("#"))
# A folded `run: >-` continues on more-indented lines; a new step (`- `) or key (`name:`) ends it.
_bd_pip = re.findall(r"pip install[^\n]*(?:\n\s+(?!- )(?![A-Za-z_-]+:\s)\S[^\n]*)*", _bd_code)
check("workflows: the Bandit job installs only that file, hash-checked, wheels only",
      len(_bd_pip) == 1 and "--require-hashes" in _bd_pip[0] and "--only-binary :all:" in _bd_pip[0]
      and "-r .github/ci-requirements/bandit.txt" in " ".join(_bd_pip[0].split()), repr(_bd_pip))
# bandit.txt is pip-compile's lockfile for bandit.in, and Dependabot re-runs pip-compile on the
# Python the lockfile's header names — which must be exactly the Python the job sets up, or it can
# pin a release the job cannot install.
_bd_py = re.search(r"python-version:\s*[\x22']?([0-9.]+)", _bd_code)
_bd_hdr = re.search(r"^# This file is autogenerated by pip-compile with [pP]ython (\d+\.\d+)$",
                    open(_bd_path, encoding="utf-8").read(), re.M)
check("workflows: Dependabot resolves the Bandit tools as the job's own Python",
      _bd_py is not None and _bd_hdr is not None and _bd_hdr.group(1) == _bd_py.group(1),
      "job=%r header=%r" % (_bd_py and _bd_py.group(1), _bd_hdr and _bd_hdr.group(1)))
check("workflows: the Bandit job's checkout does not persist the job token",
      "persist-credentials: false" in _bd_code[:_bd_code.index("actions/setup-python")])

# ── every CI tool is hash-pinned, like the Bandit job's ─────────────────────────────────────────
# pip-audit, semgrep, coverage, atheris, flake8 and esprima were installed by bare name: whatever
# PyPI had newest ran in CI, and the coverage job holds CODACY_PROJECT_TOKEN in a later step —
# which a step's code can reach on a runner with passwordless sudo. Every `pip install` in every
# workflow and Dockerfile now installs a hash-pinned file with --require-hashes, and nothing named
# on the command line. That includes the panel's own requirements.txt, a hashed pip-compile
# lockfile since the flag is the only thing OpenSSF Scorecard reads: it never opens the file.
_ci_req_dirs = {".github/ci-requirements": None, ".github/ci-requirements-checks": None}
_ci_req_files = {}
for _d in _ci_req_dirs:
    for _f in sorted(glob.glob(os.path.join(_root, _d, "*.txt"))):
        _ci_req_files[os.path.relpath(_f, _root)] = open(_f, encoding="utf-8").read()
_ci_bad = []
for _rel, _txt in _ci_req_files.items():
    _ents = [" ".join(_e.split()) for _e in re.sub(r"\\\n", " ", "\n".join(
        _l for _l in _txt.splitlines() if not _l.lstrip().startswith("#"))).splitlines() if _e.strip()]
    for _e in _ents:
        if not re.fullmatch(r"[A-Za-z0-9._-]+==[0-9][A-Za-z0-9.]*"
                            r"( ; python_version >= \x223\.[0-9]+\x22)?( --hash=sha256:[0-9a-f]{64})+", _e):
            _ci_bad.append("%s: %s" % (_rel, _e[:60]))
    if not _ents:
        _ci_bad.append("%s: no entries" % _rel)
check("workflows: every file of CI tool pins pins one version and a hash per entry",
      len(_ci_req_files) >= 7 and not _ci_bad, "files=%d bad=%r" % (len(_ci_req_files), _ci_bad[:4]))

# Every pip install, joined across `\` continuations and folded (>-) lines, token by token — in
# the workflows, and in the RUN lines of every Dockerfile (the fuzz image installs requirements.txt
# too, and OpenSSF Scorecard reads `*Dockerfile*` as well as the workflows).
def _ci_pip_installs(src, label, copies=None):
    found = []
    src = "\n".join(_l for _l in src.splitlines() if not _l.lstrip().startswith("#"))
    src = re.sub(r"\\\n\s*", " ", src)
    for _m in re.finditer(r"pip3? install[^\n]*(?:\n\s+(?!- )(?![A-Za-z_-]+:\s)\S[^\n]*)*", src):
        # A `run: |` block holds several commands; each `pip install` is its own, and the words
        # before the next one (`python -m`) belong to it, not to this one.
        for _seg in re.split(r"\bpip3? install\b", _m.group(0))[1:]:
            _toks = [_t.strip("\x22'") for _t in _seg.split()]
            while _toks and _toks[-1] in ("python", "python3", "-m"):
                _toks.pop()
            # A Dockerfile installs the copy it made: map `$SRC/requirements.txt` back to the
            # repo file its COPY line took it from.
            found.append((label, [(copies or {}).get(_t, _t) for _t in _toks]))
    return found


_ci_installs = []
for _wf in sorted(glob.glob(os.path.join(_root, ".github", "workflows", "*.yml"))):
    _ci_installs += _ci_pip_installs(open(_wf, encoding="utf-8").read(), os.path.basename(_wf))
_ci_dockerfiles = []
for _dp, _dns, _fns in os.walk(_root):
    # .claude holds other worktrees' checkouts, each with its own copy of the fuzz Dockerfile.
    _dns[:] = [_d for _d in _dns if _d not in (".git", ".claude", ".venv", "venv", "node_modules",
                                               "data", "__pycache__")]
    _ci_dockerfiles += [os.path.join(_dp, _f) for _f in _fns if "Dockerfile" in _f]
for _df in sorted(_ci_dockerfiles):
    _dsrc = open(_df, encoding="utf-8").read()
    _dcopies = {_dst: _srcp for _srcp, _dst in
                re.findall(r"^COPY\s+(\S+)\s+(\S+)\s*$", _dsrc, re.M)}
    _druns = "\n".join(_l for _l in re.sub(r"\\\n\s*", " ", _dsrc).splitlines()
                       if re.match(r"\s*RUN\s", _l))
    _ci_installs += _ci_pip_installs(_druns, os.path.relpath(_df, _root), _dcopies)
_ci_named, _ci_unhashed, _ci_srcbuild, _ci_used = [], [], [], set()
for _wf, _toks in _ci_installs:
    _i = 0
    while _i < len(_toks):
        _tk = _toks[_i]
        if _tk == "-r" and _i + 1 < len(_toks):
            _path = _toks[_i + 1]
            _ci_used.add(_path)
            if "--require-hashes" not in _toks:
                _ci_unhashed.append("%s: %s" % (_wf, _path))
            # The panel's own set is all wheels: a source build would fetch its build tools
            # unpinned and unhashed, inside pip's isolated build environment.
            if _path == "panel/install/requirements.txt" and "--only-binary :all:" not in " ".join(_toks):
                _ci_srcbuild.append("%s: %s" % (_wf, _path))
            _i += 2
            continue
        if _tk in (":all:",) or _tk.startswith("-"):
            _i += 1
            continue
        _ci_named.append("%s: %s" % (_wf, _tk))
        _i += 1
_ci_req_installs = sorted(_wf for _wf, _toks in _ci_installs if "panel/install/requirements.txt" in _toks)
check("workflows: no pip install names a package; every one installs a file, hash-checked, and the "
      "panel's own requirements.txt wheels only",
      len(_ci_installs) >= 10 and not _ci_named and not _ci_unhashed and not _ci_srcbuild
      and ".clusterfuzzlite/Dockerfile" in _ci_req_installs and len(_ci_req_installs) >= 5,
      "installs=%d named=%r unhashed=%r source-build=%r requirements.txt=%r"
      % (len(_ci_installs), _ci_named, _ci_unhashed, _ci_srcbuild, _ci_req_installs))

# ── wheels only, everywhere; the one source build is esprima, spelled so pip means it ──────────
# The check above holds the PANEL's requirements.txt to wheels. ci.yml's install of the lint tools
# (checks.txt) had no such flag, so any package pinned there could build from an sdist, running its
# setup code on the runner (Sonar githubactions:S8541). It is now `--only-binary :all:
# --no-binary=esprima`: esprima ships no wheel, and it is the only exemption. pip applies the two
# flags in the order written, so the exemption has to come AFTER `--only-binary :all:` (the other
# way round leaves esprima wheel-only and the install fails; measured with pip 26.2's own parser),
# and in the one-token `=` form, since the scan above reads a bare `--no-binary esprima` as a named
# package.
_wb_bad, _wb_exempt = [], []
for _wf, _toks in _ci_installs:
    _wb_ob = [_i for _i, _t in enumerate(_toks)
              if _t == "--only-binary=:all:"
              or (_t == "--only-binary" and _i + 1 < len(_toks) and _toks[_i + 1] == ":all:")]
    if not _wb_ob:
        _wb_bad.append("%s: not wheels-only: %s" % (_wf, " ".join(_toks)))
        continue
    _wb_files = [_toks[_i + 1] for _i, _t in enumerate(_toks[:-1]) if _t == "-r"]
    for _i, _t in enumerate(_toks):
        if not _t.startswith("--no-binary"):
            continue
        if (_t != "--no-binary=esprima" or _i < _wb_ob[-1]
                or _wb_files != [".github/ci-requirements-checks/checks.txt"]):
            _wb_bad.append("%s: source build allowed by %r: %s" % (_wf, _t, " ".join(_toks)))
        else:
            _wb_exempt.append(_wf)
check("workflows: every pip install is wheels only, and the one source build (esprima, in ci.yml) "
      "is named after --only-binary :all:",
      len(_ci_installs) >= 10 and not _wb_bad and _wb_exempt == ["ci.yml"],
      "bad=%r exempt=%r" % (_wb_bad, _wb_exempt))

# ── every https download in a workflow refuses to be redirected to http ───────────────────────
# `curl -L` follows a redirect to any protocol. The three release downloads (gitleaks, actionlint,
# the Codacy reporter) are pinned by sha256, so a downgraded body fails the checksum before it
# runs; `--proto '=https'` refuses the plain-http hop outright instead (Sonar githubactions:S6506).
_cpx_calls, _cpx_bad = [], []
for _wf in sorted(glob.glob(os.path.join(_root, ".github", "workflows", "*.yml"))):
    with open(_wf, encoding="utf-8") as _cpx_fh:
        _cpx_src = "\n".join(_l for _l in _cpx_fh.read().splitlines()
                             if not _l.lstrip().startswith("#"))
    _cpx_src = re.sub(r"\\\n\s*", " ", _cpx_src)
    for _m in re.finditer(r"(?<![\w-])curl\s[^\n;&|]*", _cpx_src):
        if "https://" not in _m.group(0):
            continue                  # the loopback health probes are plain http on purpose
        _cpx_calls.append(os.path.basename(_wf))
        _tk = [_t.strip("\x22'") for _t in _m.group(0).split()]
        if not any(_tk[_i] == "--proto" and _tk[_i + 1] == "=https" for _i in range(len(_tk) - 1)):
            _cpx_bad.append("%s: %s" % (os.path.basename(_wf), " ".join(_m.group(0).split())))
check("workflows: every curl that fetches over https refuses a redirect to http (--proto '=https')",
      {"actionlint.yml", "codacy-coverage.yml", "security.yml"} <= set(_cpx_calls) and not _cpx_bad,
      "calls=%r bad=%r" % (_cpx_calls, _cpx_bad))

# ── the fuzz image's build context: no keys, no databases, no worktree checkouts ──────────────
# .clusterfuzzlite/Dockerfile did `COPY . $SRC/linuxgsm-panel` with the repository root as its
# context (it copies panel/ and tests/fuzz/ now; see the gates after these), and Docker reads
# neither .gitignore nor .git/info/exclude, so a local fuzz build put the
# working tree's data/ (secret_key, cred_key, panel.db), the .venv, .git and every worktree under
# .claude/ into an image layer (Sonar docker:S6470). /.dockerignore is evaluated here the way
# Docker's own matcher (moby/patternmatcher) does: a leading "/" is dropped, "**/" is any depth
# (zero included), "*" and "?" stop at "/", and a path is left out when it or any parent matches.
def _dki_rx(pat):
    _o, _i = "^", 0
    while _i < len(pat):
        if pat.startswith("**", _i):
            _i += 3 if pat.startswith("**/", _i) else 2
            _o += "(.*/)?" if _i < len(pat) else ".*"
            continue
        _o += {"*": "[^/]*", "?": "[^/]"}.get(pat[_i], re.escape(pat[_i]))
        _i += 1
    return re.compile(_o + "$")


_dki_path = os.path.join(_root, ".dockerignore")
_dki_pats = []
if os.path.exists(_dki_path):
    for _l in open(_dki_path, encoding="utf-8").read().splitlines():
        _l = _l.strip()
        if _l and not _l.startswith("#"):
            _dki_neg = _l.startswith("!")
            _l = os.path.normpath(_l.lstrip("!").strip())
            _dki_pats.append((_dki_neg, _dki_rx(_l[1:] if len(_l) > 1 and _l[0] == "/" else _l)))


def _dki_out(path):
    _parts = path.split("/")
    _out = False
    for _neg, _rx in _dki_pats:
        if any(_rx.match("/".join(_parts[:_k])) for _k in range(1, len(_parts) + 1)):
            _out = not _neg
    return _out


_dki_secret = ["data/secret_key", "data/cred_key", "data/panel.db", "data/panel.db-wal",
               "data/config.json", ".git/config", ".venv/bin/python", "venv/bin/python",
               "panel/__pycache__/app.cpython-314.pyc", ".claude/settings.local.json",
               ".claude/worktrees/wt1/data/cred_key", ".claude/worktrees/wt1/app.py",
               "tests/deep/secret_key", "tests/deep/cred_key", "x/panel.db", "x/y.sqlite3",
               "x/y.db-shm", "x/z.secret", "node_modules/a/b.js"]
check(".dockerignore: the fuzz image's context leaves out keys, databases, venvs, .git and every "
      "worktree checkout, at any depth",
      bool(_dki_pats) and [_p for _p in _dki_secret if not _dki_out(_p)] == [],
      "copied=%r" % [_p for _p in _dki_secret if not _dki_out(_p)])
# ...and keeps what the build reads: the requirements, build.sh, every harness and seed, and all of
# the source the harnesses import. Walked, not listed, so a new source file is covered too.
_dki_need = []
for _dp, _dns, _fns in os.walk(_root):
    _dns[:] = [_d for _d in _dns if _d not in (".git", ".claude", ".venv", "venv", "node_modules",
                                               "data", "__pycache__")]
    _rel = os.path.relpath(_dp, _root).replace(os.sep, "/")
    for _fn in _fns:
        _rp = _fn if _rel == "." else _rel + "/" + _fn
        if (_rp.startswith(("tests/fuzz/corpus/", ".clusterfuzzlite/"))
                or re.search(r"\.(py|sh|txt|json|ya?ml|in|cfg|toml|html|js|css|md)$", _fn)):
            _dki_need.append(_rp)
check(".dockerignore: ...and keeps every file the fuzz build reads (requirements, build.sh, the "
      "harnesses, their seeds, the source)",
      len(_dki_need) > 200 and "panel/install/requirements.txt" in _dki_need
      and ".clusterfuzzlite/build.sh" in _dki_need
      and any(_p.startswith("tests/fuzz/corpus/") for _p in _dki_need)
      and [_p for _p in _dki_need if _dki_out(_p)] == [],
      "need=%d dropped=%r" % (len(_dki_need), [_p for _p in _dki_need if _dki_out(_p)][:6]))

# ── the fuzz image copies what its build reads, never the whole context (Sonar docker:S6470) ──
# `COPY .` put the entire repository into the layer, and .dockerignore was the only thing between
# it and the working tree's secrets. The image now copies panel/ and tests/fuzz/, which is enough
# only while every harness imports nothing from the repository outside panel/ — so that is held
# too: a harness reaching for app.py, db_maintenance.py or a new top-level module fails here, not
# as a fuzzer that dies on its first input.
_fz_df = open(os.path.join(_root, ".clusterfuzzlite", "Dockerfile"), encoding="utf-8").read()
_fz_copies = [_l.split()[1:-1] for _l in _fz_df.splitlines()
              if _l.split()[:1] in (["COPY"], ["ADD"])]
_fz_wide = [_src for _srcs in _fz_copies for _src in _srcs
            if _src.rstrip("/") in (".", "") or any(_g in _src for _g in "*?[")]
check("fuzz image: the Dockerfile copies named paths, never the build context",
      bool(_fz_copies) and not _fz_wide
      and ["panel"] in _fz_copies and ["tests/fuzz"] in _fz_copies,
      "COPY sources %r, context-wide %r" % (_fz_copies, _fz_wide))
_fz_top = {os.path.splitext(_n)[0] for _n in os.listdir(_root)
           if (_n.endswith(".py") or os.path.isdir(os.path.join(_root, _n))) and not _n.startswith(".")}
_fz_bad = []
for _fz in sorted(glob.glob(os.path.join(_root, "tests", "fuzz", "fuzz_*.py"))):
    _fz_tree = _ast.parse(open(_fz, encoding="utf-8").read())
    _fz_names = [_a.name for _n in _ast.walk(_fz_tree) if isinstance(_n, _ast.Import) for _a in _n.names]
    _fz_names += [_n.module for _n in _ast.walk(_fz_tree) if isinstance(_n, _ast.ImportFrom) and _n.module]
    _fz_names += [_c.value for _n in _ast.walk(_fz_tree) if isinstance(_n, _ast.Tuple)
                  for _c in _n.elts if isinstance(_c, _ast.Constant) and isinstance(_c.value, str)
                  and _c.value.split(".")[0] in _fz_top]   # the importlib _dep lists
    _fz_bad += ["%s: %s" % (os.path.basename(_fz), _m) for _m in _fz_names
                if _m.split(".")[0] in _fz_top and _m.split(".")[0] != "panel"]
check("fuzz image: every harness imports from the repository only under panel/ (what the image copies)",
      len(glob.glob(os.path.join(_root, "tests", "fuzz", "fuzz_*.py"))) >= 6 and not _fz_bad,
      "outside panel/: %r" % _fz_bad)

# ── the helper fetches Tailscale's installer over https only, every hop ───────────────────────
# do_tailscale_install downloads install.sh and root runs it. Nothing checks the body, so TLS on
# each redirect hop is all that stands between the network and a root shell script: `-L` alone
# follows a redirect to plain http. Called here with curl stubbed to fail, so nothing is installed.
import io as _tsp_io                                                               # noqa: E402
import types as _tsp_types                                                         # noqa: E402
_tsp_runs = []
_tsp_saved = (_helper.subprocess, _helper.resolve, _helper.os, sys.stderr)
_tsp_tmp = _tempfile.mkdtemp(prefix="tsinstall-")


class _TspOs:
    """The real os, with the helper's fixed /run path moved into a temp dir."""

    def __getattr__(self, name):
        return getattr(os, name)

    @staticmethod
    def _p(path):
        return os.path.join(_tsp_tmp, "i.sh") if path == "/run/panel-tailscale-install.sh" else path

    def open(self, path, *a):
        return os.open(self._p(path), *a)

    def unlink(self, path):
        return os.unlink(self._p(path))


try:
    _helper.subprocess = _tsp_types.SimpleNamespace(
        run=lambda argv, **kw: (_tsp_runs.append(list(argv)), _sp.CompletedProcess(argv, 6))[1],
        PIPE=_sp.PIPE, STDOUT=_sp.STDOUT, TimeoutExpired=_sp.TimeoutExpired)
    _helper.resolve = lambda n: "/usr/bin/" + n
    _helper.os = _TspOs()
    sys.stderr = _tsp_io.StringIO()
    _tsp_rc = _helper.do_tailscale_install([], "")
finally:
    _helper.subprocess, _helper.resolve, _helper.os, sys.stderr = _tsp_saved
    _shutil.rmtree(_tsp_tmp, ignore_errors=True)
check("helper: the Tailscale installer is fetched https-only, redirects included "
      "(curl --proto =https)",
      _tsp_rc == 1 and _tsp_runs == [["/usr/bin/curl", "--proto", "=https", "-fsSL",
                                      "https://tailscale.com/install.sh"]],
      repr((_tsp_rc, _tsp_runs)))

# The scan above reads workflows as TEXT, so it passes a file GitHub cannot load. A one-line
# `run: pip install --only-binary :all: -r ...` is exactly that: in a plain YAML scalar ": " is a
# mapping indicator, so the whole workflow fails to parse ("mapping values are not allowed here")
# and none of its jobs run. It passed this suite once. Every plain scalar in .github's YAML must
# hold no ": " and not end in ":"; a block (`|`, `>`) or a quoted string may.
def _yaml_plain_colons(text):
    bad, block = [], None
    for _no, _ln in enumerate(text.splitlines(), 1):
        _st = _ln.lstrip()
        _ind = len(_ln) - len(_st)
        if block is not None:
            if not _st or _ind > block:
                continue            # inside a block scalar: shell text, anything goes
            block = None
        if not _st or _st.startswith("#"):
            continue
        _m = re.match(r"(-\s+)?[A-Za-z0-9_.-]+:\s+(\S.*)$", _st)
        if not _m:
            continue
        _v = re.split(r"\s#", _m.group(2), maxsplit=1)[0].strip()
        if re.fullmatch(r"[|>][-+0-9]*", _v):
            block = _ind + len(_m.group(1) or "")     # the key's own column
            continue
        if _v[:1] in "'\x22[{&*!":
            continue
        if ": " in _v or _v.endswith(":"):
            bad.append("%d: %s" % (_no, _st[:80]))
    return bad


_yp_bad = []
_yp_files = sorted(glob.glob(os.path.join(_root, ".github", "**", "*.y*ml"), recursive=True))
for _yf in _yp_files:
    _yp_bad += ["%s:%s" % (os.path.relpath(_yf, _root), _b)
                for _b in _yaml_plain_colons(open(_yf, encoding="utf-8").read())]
check("workflows: no plain YAML scalar holds ': ', which would stop the file loading at all",
      len(_yp_files) >= 15 and not _yp_bad, "files=%d bad=%r" % (len(_yp_files), _yp_bad[:4]))
check("workflows: ...and the scan flags a one-line `run:` with `:all: ` but not a block or a quote "
      "(control)",
      _yaml_plain_colons("      - run: pip install --only-binary :all: -r r.txt\n") == [
          "1: - run: pip install --only-binary :all: -r r.txt"]
      and _yaml_plain_colons("      - run: |\n          pip install --only-binary :all: -r r.txt\n"
                             "        with:\n          script: |\n            text: `ban: ${ip}`,\n"
                             "        name: \x22a: b\x22\n") == [])
check("workflows: ...and every pinned tool file is installed by some job, and exists",
      set(_ci_req_files) <= _ci_used
      and all(os.path.exists(os.path.join(_root, _u)) for _u in _ci_used),
      "unused=%r missing=%r" % (sorted(set(_ci_req_files) - _ci_used),
                                sorted(_u for _u in _ci_used
                                       if not os.path.exists(os.path.join(_root, _u)))))

# Every file of tool pins is a pip-compile lockfile with its .in beside it, so Dependabot updates it
# by re-running pip-compile — resolving the WHOLE set — instead of bumping each pin on its own past
# what the tool itself allows (its first grouped PR did exactly that: semgrep pins click, and the
# bump broke the Semgrep job). Dependabot compiles on the Python the header names, which must be
# the OLDEST Python that installs the directory: 3.11 for ci-requirements (Bandit, pip-audit,
# Semgrep), and the matrix's oldest for ci-requirements-checks.
_ci_matrix_py = sorted(re.findall(r"^\s*python:\s*\x22(3\.[0-9]+)\x22", _ci_wf, re.M),
                       key=lambda v: int(v.split(".")[1]))
_ci_dep = open(os.path.join(_root, ".github", "dependabot.yml"), encoding="utf-8").read()
_ci_want_py = {".github/ci-requirements": "3.11",
               ".github/ci-requirements-checks": _ci_matrix_py[0] if _ci_matrix_py else None}
_ci_lock_bad = []
for _rel, _txt in _ci_req_files.items():
    _hdr = re.search(r"^# This file is autogenerated by pip-compile with [pP]ython (\d+\.\d+)$",
                     _txt, re.M)
    _in = os.path.join(_root, _rel[:-len(".txt")] + ".in")
    if not os.path.exists(_in):
        _ci_lock_bad.append("%s: no %s" % (_rel, os.path.basename(_in)))
    if not _hdr or _hdr.group(1) != _ci_want_py.get(os.path.dirname(_rel)):
        _ci_lock_bad.append("%s: compiled on %s, want %s"
                            % (_rel, _hdr and _hdr.group(1), _ci_want_py.get(os.path.dirname(_rel))))
check("workflows: every tool pin file is a pip-compile lockfile beside its .in, compiled on the "
      "oldest Python that installs it",
      bool(_ci_matrix_py) and not _ci_lock_bad
      and 'directory: "/.github/ci-requirements"' in _ci_dep
      and 'directory: "/.github/ci-requirements-checks"' in _ci_dep, repr(_ci_lock_bad))
# gamedig's lockfile moves ONLY through Dependabot now (the hosts stopped fetching from the
# registry), so the entry is what keeps it current: npm, the directory the lockfile is in, a
# cooldown (a release pulled in its first days never reaches a PR), and gamedig majors ignored (the
# query types are written for 5). Dependency Review must see the change, or a bump that adds a
# vulnerable package slides past it: it is path-filtered.
_ci_dep_blocks = re.split(r"\n(?=  - package-ecosystem: )", _ci_dep)
# gamedig's entry alone: .github/lhci (the Lighthouse job's tree) has an npm entry of its own (part327).
_ci_npm = [_b for _b in _ci_dep_blocks if _b.lstrip().startswith('- package-ecosystem: "npm"\n    directory: "/tools/gamedig"\n')]


def _ci_on_block(w):
    """Return a workflow's top-level `on:` block, its key line to the next top-level key ("" without one).

    Taken as the text before `permissions:`, a workflow with `permissions:` above `on:` read as having
    no path filter at all (review 1123).
    """
    out = None
    for ln in w.replace("\r\n", "\n").split("\n"):
        if out is None:
            out = [ln] if re.match(r"""(?:on|"on"|'on'):""", ln) else None
        elif ln[:1] in ("", " ", "\t", "#"):
            out.append(ln)
        else:
            break
    return "\n".join(out or [])


_ci_dr = open(os.path.join(_root, ".github", "workflows", "dependency-review.yml"),
              encoding="utf-8").read()
_ci_dr_on = _ci_on_block(_ci_dr)
check("dependabot: tools/gamedig's lockfile has an npm entry with a cooldown, gamedig majors ignored",
      len(_ci_npm) == 1 and 'directory: "/tools/gamedig"' in _ci_npm[0]
      and re.search(r"\n    cooldown:\n      default-days: [1-9]", _ci_npm[0]) is not None
      and re.search(r'- dependency-name: "gamedig"\n\s+update-types: \["version-update:semver-major"\]',
                    _ci_npm[0]) is not None,
      repr(_ci_npm))
check("dependency review: runs on a change to gamedig's package.json or lockfile (it runs on every "
      "pull request, unfiltered)",
      re.search(r"^  pull_request:\n    branches: \[ main \]\n(?!    paths)", _ci_dr_on, re.M) is not None
      and "\n    paths" not in _ci_dr_on, _ci_dr_on[-400:])
# ...and a workflow that runs only on listed paths must list the pinned files it installs, or a
# Dependabot bump of that file is never tested. The list is `on: paths:` or, since the required
# checks moved to scope steps, a step's `scope=( ... )` (fuzz.yml, cflite_pr.yml): its comment lines
# are dropped, and each entry is a glob.
import fnmatch as _fnm06  # noqa: E402


_ps06_spec = _ilu.spec_from_file_location("pr_scope06", os.path.join(_root, ".github", "scripts", "pr_scope.py"))
_ps06 = _ilu.module_from_spec(_ps06_spec)
_ps06_spec.loader.exec_module(_ps06)


def _ci_path_entry(text):
    """One `paths:` entry as (pattern, excluded): quotes and a trailing comment dropped, a leading `!` read."""
    e = re.sub(r"\s+#.*$", "", text).strip().strip("'\"")
    return (e[1:], True) if e.startswith("!") else (e, False)


def _ci_paths_key(s, key="paths"):
    """None when stripped line `s` is no `key:` key; else its value, a trailing comment dropped ("" opens a block list)."""
    m = re.match(re.escape(key) + r":(?:[ \t]+(.*))?$", s)
    return None if m is None else re.sub(r"(?:^|\s+)#.*$", "", m.group(1) or "").strip()


def _ci_flow_paths(value):
    """A `paths:` key's own value: a flow list's entries, or, for anything else, one entry no file matches."""
    if value.startswith("[") and value.endswith("]"):
        return [_ci_path_entry(e) for e in value[1:-1].split(",") if e.strip()]
    return [("\0unreadable paths: " + value, False)]


def _ci_in_list(s, ind, indent):
    """Whether stripped line `s`, at indent `ind`, still belongs to a block list under a key at `indent`."""
    return not s or s.startswith("#") or (s.startswith("- ") and ind >= indent)


def _ci_flow_mapping(s, key):
    """A flow-mapping on: line's list (a paths list no file matches, a paths-ignore list every file matches), else None."""
    if not re.search(r":[ \t]*\{", re.sub(r"(?:^|\s)#.*$", "", s)):
        return None
    return [("\0unreadable flow mapping: " + s, False)] if key == "paths" else [("**", False)]


def _ci_on_path_lists(on, key="paths"):
    """Return each `paths:` list of an `on:` block (a paths-ignore list is not one), in order, as [(pattern, excluded)].

    With `key="paths-ignore"`, each paths-ignore list instead, read the same way.

    Block entries at the key's indent or deeper, a flow list (`paths: ['a/*', 'b']`), and a comment
    after the key. Read as one shape only, any other gave [] and the workflow passed as unfiltered; a
    list that cannot be read, or one with no entries, comes back as one entry no file matches, so
    every install it should watch is named. A flow mapping (`pull_request: { paths: [...] }`) is not read
    at all (review 1124): it is a paths list no file matches, and a paths-ignore list every file matches.
    """
    lists, cur, indent = [], None, 0
    for ln in on.replace("\r\n", "\n").splitlines():
        s, ind = ln.strip(), len(ln) - len(ln.lstrip())
        if cur is not None and _ci_in_list(s, ind, indent):
            cur.extend([_ci_path_entry(s[2:])] if s.startswith("- ") else [])
            continue
        flow = _ci_flow_mapping(s, key)
        if flow:
            cur = None
            lists.append(flow)
            continue
        cur, value = None, _ci_paths_key(s, key)
        if value == "":
            cur, indent = [], ind
            lists.append(cur)
        elif value is not None:
            lists.append(_ci_flow_paths(value))
    return [lst or [("\0an empty paths list", False)] for lst in lists]


def _ci_on_paths(on):
    """Return the patterns of an `on:` block's `paths:` lists, in order (an excluding `!` entry keeps its `!`)."""
    return [("!" if neg else "") + pat for lst in _ci_on_path_lists(on) for pat, neg in lst]


def _ci_watched(path, entries):
    """Whether one `paths:` list runs the workflow for a change to `path`: the last entry matching it decides."""
    hit = False
    for pat, neg in entries:
        if _ps06._glob_re(pat).match(path):
            hit = not neg
    return hit


_CI_JOB_KEY = r"^  ([A-Za-z_][\w-]*):[ \t]*(?:#[^\n]*)?$"
# Quoted or not, and across a folded or backslash-continued line break (review 1123: a quoted path dropped out).
_CI_INSTALL = r"""-r(?:\s|\\\n)+['"]?(\.github/ci-requirements[^\s'"]*\.txt)"""


def _ci_jobs_watch(w):
    """Return [(job, its -r installs, the on: paths lists, its own scope=( ... ) entries)] for a workflow.

    `on: paths` is matched the way GitHub does (`*` within one name: pr_scope's _glob_re; `!` excludes;
    each trigger's list on its own); a scope list is a bash `[[ $f == $g ]]` pattern, where `*`
    crosses `/` (fnmatch). A `jobs:` line or a job's key line may end in a comment, and CRLF is read.
    """
    w = w.replace("\r\n", "\n")
    on = _ci_on_block(w)
    head = re.search(r"^jobs:[ \t]*(?:#[^\n]*)?$", w, re.M)
    parts = re.split(_CI_JOB_KEY, w[head.end():] if head else "", flags=re.M)
    out = []
    for job, block in zip(parts[1::2], parts[2::2]):
        # A scope list closes on its own `)` line, a comment after it allowed: read only as a bare `)`,
        # a `)  # end` ran the list on to a later `)` and took every quoted word between as an entry.
        scope = [e for t in re.findall(r"\n[ \t]+scope=\(\n(.*?)\n[ \t]+\)[ \t]*(?:#[^\n]*)?\n", block, re.S)
                 for e in re.findall(r"'([^']+)'", "\n".join(ln for ln in t.splitlines()
                                                              if not ln.strip().startswith("#")))]
        out.append((job, sorted(set(re.findall(_CI_INSTALL, block))), _ci_on_path_lists(on),
                    scope if "scope=(" in block else None))
    return out


def _ci_unwatched_of(name, w):
    """List `name: file` for each pinned file a job installs that one of the filters it runs under misses.

    A trigger's paths-ignore list misses a file it matches: GitHub skips the run for a change to it.
    """
    w = w.replace("\r\n", "\n")
    ignores = _ci_on_path_lists(_ci_on_block(w), "paths-ignore")
    return ["%s %s: %s (%s)" % (name, job, u, why) for job, installs, on_lists, scope in _ci_jobs_watch(w)
            for u in installs for why in _ci_misses(u, on_lists, ignores, scope)]


def _ci_misses(u, on_lists, ignores, scope):
    """Which filters a job runs under miss pinned file `u`, in order: on: paths, on: paths-ignore, its scope list."""
    return (["on: paths"] * any(not _ci_watched(u, lst) for lst in on_lists)
            + ["on: paths-ignore"] * any(_ci_watched(u, lst) for lst in ignores)
            + ["scope"] * (scope is not None and not any(_fnm06.fnmatchcase(u, e) for e in scope)))


def _ci_split_gaps(name, w):
    """Name a workflow whose jobs were not all read: its jobs' installs must be all of its installs."""
    jobs = _ci_jobs_watch(w)
    whole = set(re.findall(_CI_INSTALL, w))
    read = {u for _j, inst, _o, _s in jobs for u in inst}
    has_jobs = re.search(r"^jobs:", w.replace("\r\n", "\n"), re.M) is not None
    return ["%s: %s" % (name, sorted(whole - read) or "no job read")] if whole != read or (has_jobs and not jobs) else []


def _ci_on_first(w):
    """Whether workflow text `w` has a top-level `on:` block, above its top-level `permissions:` if it has one."""
    keys = [ln.split(":")[0].strip("'\"") for ln in w.replace("\r\n", "\n").split("\n") if ln[:1] not in ("", " ", "\t", "#")]
    return bool(_ci_on_block(w)) and "on" in keys and keys.index("on") < (keys + ["permissions"]).index("permissions")


_ci_wf_all = sorted(glob.glob(os.path.join(_root, ".github", "workflows", "*")))
_ci_wf_odd = [os.path.basename(_f) for _f in _ci_wf_all
              if not _f.endswith(".yml") or not _ci_on_first(open(_f, encoding="utf-8").read())]
# Every workflow gate here (and in part19, 26, 29, 42, 223) globs *.yml; GitHub loads *.yaml too. Many
# readers also take `on:` as the text before `permissions:`: each workflow's `on:` comes first.
check("workflows: every file in .github/workflows is a .yml workflow with a top-level on: block above its "
      "permissions: (the gates glob *.yml, and some read the text above permissions: as on:)",
      len(_ci_wf_all) >= 20 and not _ci_wf_odd, repr(_ci_wf_odd))
eq("workflows: (control) a .yaml workflow, one with permissions: above on:, and one with no on: are named",
   [_ci_on_first(_t) for _t in ("name: x\non:\n  push:\npermissions: {}\njobs:\n", "permissions: {}\non: push\n",
                                "name: x\njobs:\n  on:\n", "\"on\": [push]\njobs:\n")], [True, False, False, True])
_ci_unwatched, _ci_judged, _ci_gaps = [], [], []
for _wf in sorted(glob.glob(os.path.join(_root, ".github", "workflows", "*.yml"))):
    _w = open(_wf, encoding="utf-8").read()
    for _job, _inst06, _onp, _sc in _ci_jobs_watch(_w):
        _ci_judged += [(os.path.basename(_wf), _u) for _u in _inst06 if _onp or _sc is not None]
    _ci_unwatched += _ci_unwatched_of(os.path.basename(_wf), _w)
    _ci_gaps += _ci_split_gaps(os.path.basename(_wf), _w)
check("workflows: a path-filtered workflow runs when a pinned tool file it installs changes (its on: paths "
      "or its scope step's list; fuzz.yml's atheris.txt is judged), and every workflow's jobs were read (their "
      "installs are all of its installs)",
      ("fuzz.yml", ".github/ci-requirements/atheris.txt") in _ci_judged and not _ci_unwatched and not _ci_gaps,
      repr((_ci_unwatched, _ci_gaps, _ci_judged)))
_ci_ctl2 = ("on:\r\n  push:\r\n    paths:   # the watched files\r\n    - '.github/**'\r\n    - '!.github/ci-requirements/**'\r\n"
            "  pull_request:\r\n    paths: ['.github/**', 'x']\r\npermissions: {}\r\njobs:  # all\r\n  a:  # job\r\n"
            "    steps:\r\n      - run: |\r\n          scope=(\r\n            'z/**'\r\n          )  # end\r\n"
            "          for g in '.github/**'; do :; done\r\n          x=(\r\n          )\r\n"
            "          pip install -r .github/ci-requirements/x.txt\r\n"
            # A job key with no comment after it: under CRLF only the normalisation splits it off.
            "  b:\r\n    steps:\r\n      - run: pip install -r .github/ci-requirements/y.txt\r\n")
eq("workflows: (control) a paths key with a comment, entries at the key's indent, a flow list, a `!` exclusion "
   "applied in order, CRLF, a commented jobs: and job line, and a scope list closed by `)  # end` are all read",
   (_ci_on_paths(_ci_ctl2.split("permissions:")[0]), _ci_unwatched_of("d.yml", _ci_ctl2), _ci_split_gaps("d.yml", _ci_ctl2)),
   ([".github/**", "!.github/ci-requirements/**", ".github/**", "x"],
    ["d.yml a: .github/ci-requirements/x.txt (on: paths)", "d.yml a: .github/ci-requirements/x.txt (scope)",
     "d.yml b: .github/ci-requirements/y.txt (on: paths)"], []))
eq("workflows: (control) ...under CRLF each job is read apart, with its own installs and its scope list",
   [(_j, _i, _s) for _j, _i, _o, _s in _ci_jobs_watch(_ci_ctl2)],
   [("a", [".github/ci-requirements/x.txt"], ["z/**"]), ("b", [".github/ci-requirements/y.txt"], None)])
eq("workflows: (control) a trigger written as a flow mapping is named for its paths list and for its paths-ignore "
   "list, never read as unfiltered (review 1124)",
   [_ci_unwatched_of("f.yml", "on:\n  pull_request: " + _fm + "\npermissions: {}\njobs:\n  a:\n    steps:\n"
                     "      - run: pip install -r .github/ci-requirements/x.txt\n")
    for _fm in ("{ paths: ['docs/**'] }", "{paths-ignore: ['.github/**']}  # flow")],
   [["f.yml a: .github/ci-requirements/x.txt (on: paths)", "f.yml a: .github/ci-requirements/x.txt (on: paths-ignore)"]] * 2)
eq("workflows: (control) a paths list that cannot be read, or has no entries, watches nothing (named, not passed)",
   [_ci_watched(".github/ci-requirements/x.txt", _l) for _l in
    _ci_on_path_lists("on:\n  push:\n    paths: &anchor\n  pull_request:\n    paths:\n    paths-ignore:\n      - a\n")],
   [False, False])
_ci_ctl = ("on:\n  push:\n    paths:\n      - '.github/*'\n    paths-ignore:\n      - '.github/ci-requirements/**'\n"
           "permissions: {}\njobs:\n  a:\n    steps:\n      - run: |\n          scope=(\n            # '.github/ci-requirements/x.txt'\n"
           "            'z/**'\n          )\n          pip install -r .github/ci-requirements/x.txt\n"
           "  b:\n    steps:\n      - run: pip install -r .github/ci-requirements/y.txt\n")
eq("workflows: ...on: paths is matched as GitHub does (`*` stays in one folder) and a paths-ignore entry is not a "
   "watch; a scope list's comment line is no entry and each job is judged by its own list (control)",
   (_ci_on_paths(_ci_ctl.split("permissions:")[0]), _ci_unwatched_of("c.yml", _ci_ctl)),
   ([".github/*"], ["c.yml a: .github/ci-requirements/x.txt (on: paths)",
                    "c.yml a: .github/ci-requirements/x.txt (on: paths-ignore)", "c.yml a: .github/ci-requirements/x.txt (scope)",
                    "c.yml b: .github/ci-requirements/y.txt (on: paths)", "c.yml b: .github/ci-requirements/y.txt (on: paths-ignore)"]))
eq("workflows: (control) a trigger whose paths-ignore list matches a pinned file it installs is named (GitHub "
   "skips the run for a change to that file); a `!` entry re-includes it",
   [_ci_unwatched_of("i.yml", "on:\n  pull_request:\n    paths-ignore:\n      - " + _ig + "\npermissions: {}\njobs:\n"
                     "  a:\n    steps:\n      - run: pip install -r .github/ci-requirements/x.txt\n")
    for _ig in ("'.github/ci-requirements/**'", "'.github/ci-requirements/**'\n      - '!.github/ci-requirements/x.txt'",
                "docs/**")],
   [["i.yml a: .github/ci-requirements/x.txt (on: paths-ignore)"], [], []])
eq("workflows: (control) the on: block is read where it stands, below a top-level permissions: too, and an install "
   "is read quoted or with its path on the next (folded or continued) line (review 1123)",
   [_ci_unwatched_of("p.yml", "name: x\npermissions: {}\non:\n  pull_request:\n    paths: ['docs/**']\njobs:\n  a:\n"
                     "    steps:\n      - run: pip install " + _in + "\n")
    for _in in ("-r .github/ci-requirements/x.txt", "-r '.github/ci-requirements/x.txt'",
                "-r\n          \".github/ci-requirements/x.txt\"", "-r \\\n          .github/ci-requirements/x.txt")],
   [["p.yml a: .github/ci-requirements/x.txt (on: paths)"]] * 4)

# ── gitleaks may not exempt a README from the secret scan ──────────────────────────────────────
# The allowlist carried `paths = ['''README\\.md''']`. gitleaks path patterns are unanchored
# searches, so that exempted all four READMEs outright, for placeholders the match regexes already
# cover — and a README is where a real token gets pasted while documenting a setup. Any path
# exemption must now be anchored to one file (^...$) and must not match a README. Read as text,
# with comment lines dropped first: this has to run on the 3.10 CI matrix, which has no tomllib.
_gl_txt = "\n".join(_l for _l in open(os.path.join(_root, ".github", "gitleaks.toml"),
                                       encoding="utf-8").read().splitlines()
                     if not _l.lstrip().startswith("#"))
_gl_paths_blk = re.search(r"^\s*paths\s*=\s*\[(.*?)\]", _gl_txt, re.M | re.S)
_gl_paths = [_a or _b or _c for _a, _b, _c in
             re.findall(r"'''(.*?)'''|'([^'\n]*)'|\x22([^\x22\n]*)\x22",
                        _gl_paths_blk.group(1) if _gl_paths_blk else "")]
_gl_readmes = sorted(os.path.relpath(_f, _root) for _f in
                     glob.glob(os.path.join(_root, "**", "README*"), recursive=True)
                     if ".venv" not in _f and "node_modules" not in _f)
check("gitleaks: the config was read (it still carries its placeholder allowlist)",
      "regexes = [" in _gl_txt and "tskey-auth-" in _gl_txt and "useDefault = true" in _gl_txt)
_gl_bad = [_pp for _pp in _gl_paths
           if not (_pp.startswith("^") and _pp.endswith("$"))
           or any(re.search(_pp, _rf) for _rf in _gl_readmes + ["docs/README.md"])]
check("gitleaks: no path exemption is unanchored or takes a README out of the scan",
      not _gl_bad, "exempts: %r" % _gl_bad)
# install.sh pins NodeSource's public key fingerprint as NODESOURCE_KEY_FPR="<40 hex>", and the
# default generic-api-key rule reads that as a credential: the blocking secret scan went red on the
# PR range and, after merge, on every full-history run of main (the literal is in history from
# 4bc9cba; history is not rewritten). The allowlist must carry THIS assignment — the whole match,
# since regexTarget = "match" — and must not be a wildcard over the variable, so a rotated key is
# looked at. gitleaks searches each allowlist regex in the match; Go and Python agree on literals.
_gl_rx_blk = re.search(r"^\s*regexes\s*=\s*\[(.*?)^\s*\]", _gl_txt, re.M | re.S)
_gl_rxs = re.findall(r"'''(.*?)'''", _gl_rx_blk.group(1) if _gl_rx_blk else "")
_gl_fpr = re.findall(r'^\s*(NODESOURCE_KEY_FPR="[0-9A-F]{40}")\s*$',
                     open(os.path.join(_root, "install.sh"), encoding="utf-8").read(), re.M)
check("gitleaks: install.sh still pins the NodeSource fingerprint (the gate below has a subject)",
      len(_gl_fpr) == 1, repr(_gl_fpr))
check("gitleaks: the allowlist clears install.sh's NodeSource fingerprint assignment",
      bool(_gl_fpr) and all(any(re.search(_rx, _m) for _rx in _gl_rxs) for _m in _gl_fpr),
      "assignments %r, allowlist %r" % (_gl_fpr, _gl_rxs))
check("gitleaks: the fingerprint exemption is that one value, not every NODESOURCE_KEY_FPR",
      not any(re.search(_rx, 'NODESOURCE_KEY_FPR="' + "0" * 40 + '"') for _rx in _gl_rxs))
# part13 assigns a wrapper to _persist_host_key, and generic-api-key read the assignment as a
# credential (PR #371). The finding's MATCH, as gitleaks reported it, is the whole assignment; the
# allowlist clears that and nothing wider. The same name given any other value must still be found.
_gl_pin_match = "_sm_core._persist_host_key = _pl_traced_persist10"
_gl_pin_src = open(os.path.join(_root, "tests", "unit", "part13.py"), encoding="utf-8").read()
check("gitleaks: the pin-trace assignment the allowlist clears is still in part13 (it has a subject)",
      _gl_pin_match in _gl_pin_src)
check("gitleaks: the allowlist clears part13's pin-trace assignment",
      any(re.search(_rx, _gl_pin_match) for _rx in _gl_rxs), repr(_gl_rxs[-2:]))
check("gitleaks: ...and only that value: the same name given a key-shaped value is still found",
      not any(re.search(_rx, "_persist_host_key = " + "Zq8" * 8) for _rx in _gl_rxs))
# The JS coverage walk typed a sequential stand-in Ubuntu Pro token that generic-api-key reads as a
# credential. The tree types a non-secret value now; the allowlist clears the old literal, which is
# still in the PR's range (13e3441), and nothing wider: a different token in that field, or the same
# value in another field, must still be found.
_gl_flows = open(os.path.join(_root, "tools", "js_coverage", "flows.py"), encoding="utf-8").read()
_gl_upro = "J.type('#upro-token', 'C1234567890abcdef')"
# The two negative controls are BUILT, not written out: as literals they are exactly what
# generic-api-key flags, and the secret scan went red on this gate's own probes (12d1466).
_gl_other_value = _gl_upro.replace("1234567890", "".join(str(9 - _i) for _i in range(10)))
_gl_other_field = _gl_upro.replace("#upro-", "#" + "api-")
check("gitleaks: the coverage walk no longer types the old stand-in token (the exemption is history-only)",
      "C1234567890abcdef" not in _gl_flows and "#upro-token" in _gl_flows)
check("gitleaks: the allowlist clears the old stand-in token in the Ubuntu Pro field, and only there",
      any(re.search(_rx, _gl_upro) for _rx in _gl_rxs)
      and not any(re.search(_rx, _gl_other_value) for _rx in _gl_rxs)
      and not any(re.search(_rx, _gl_other_field) for _rx in _gl_rxs))

# ── The docs state numbers that the code owns — pin them ──────────────────────────────────────
# Every one of these was wrong at the time of writing, and none of them could be. SECURITY.md said
# "43 verbs" against 86; the CHANGELOG said 77 in the same release; README advertised 18 alert
# events against 19, and listed `super_admin` as a grantable permission two years after it stopped
# being one. Prose does not enforce itself, so the numbers get gates like everything else.
# SECURITY.md lives in .github/ (one of the three locations GitHub reads a security policy
# from — root, docs/, .github/). Resolved rather than hardcoded, and RAISING when no copy is
# found, so moving it between those three turns this red instead of skipping the gate.
def _docsrc(leaf):
    """Source text of a repo doc, wherever GitHub allows it to live. Raises if absent."""
    for _cand in (leaf, os.path.join(".github", leaf), os.path.join("docs", leaf)):
        _fp = os.path.join(_root, _cand)
        if os.path.exists(_fp):
            return open(_fp, encoding="utf-8").read()
    raise FileNotFoundError("no %s in ./, .github/ or docs/ — a docs gate lost its subject" % leaf)


_sec = _docsrc("SECURITY.md")
_features = _docsrc("features.md")
_perms = _docsrc("permissions.md")

# The census table quotes the sudo=True ceiling the escalation ratchet above enforces. It said 3
# for a release after the NodeSource step became a verb and the real number was 2.
check("docs: SECURITY.md's census table states the ratchet's sudo=True count",
      "| `run_command(..., sudo=True)` | %d |" % _CEILING["sudo=True"] in _sec,
      "ratchet %d; SECURITY.md says %s" % (_CEILING["sudo=True"], (re.search(
          r"\| `run_command\(\.\.\., sudo=True\)` \| (\d+) \|", _sec) or ["?", "?"])[1]))
check("docs: SECURITY.md states the real verb count",
      "%d verbs" % len(_privmod.verbs()) in _sec,
      "table has %d; SECURITY.md says %s"
      % (len(_privmod.verbs()),
         (re.search(r"(\d+) verbs", _sec) or ["?", "?"])[1]))
check("docs: features.md states the real number of alert events",
      "%d events" % len(N.EVENTS) in _features,
      "EVENTS has %d; features.md says %s"
      % (len(N.EVENTS), (re.search(r"for (\d+) events", _features) or ["?", "?"])[1]))
# The systemd unit list in SECURITY.md must name every unit the verb table actually accepts.
check("docs: SECURITY.md's systemd unit list matches privileged.UNITS",
      all(("`%s`" % _u) in _sec for _u in _privmod.UNITS),
      "missing from the doc: %s" % [_u for _u in _privmod.UNITS if ("`%s`" % _u) not in _sec])
# super_admin is the is_superadmin FLAG, not a permission. Documenting it as grantable sends an
# operator looking for a tickbox that was deliberately removed.
from panel.security import auth as _authmod
check("docs: permissions.md does not offer super_admin as a grantable permission",
      "| `super_admin` |" not in _perms)
check("docs: ...and it really is not one", "super_admin" not in _authmod.ALL_PERMISSIONS)
# ...and it names every permission that IS one (review 1013a): use_terminal, a shell on a host as
# the panel's own account, was the one missing, and the most powerful of them.
_r20d_perm_table = (_perms.split("| Permission | Grants |", 1)[1].split("\n\n", 1)[0]
                    if "| Permission | Grants |" in _perms else "")
check("docs: permissions.md's Permissions table names every grantable permission",
      _r20d_perm_table != "" and all("`%s`" % _p in _r20d_perm_table for _p in _authmod.ALL_PERMISSIONS),
      "missing: %s" % sorted(_p for _p in _authmod.ALL_PERMISSIONS if "`%s`" % _p not in _r20d_perm_table))

# Every fuzz harness must be listed in its README and run by the workflow matrix. The README
# documented 4 of 6 (console and cron were missing), which is how a target quietly stops being
# maintained.
_fuzz_dir = os.path.join(_root, "tests", "fuzz")
_harnesses = sorted(os.path.basename(f)[len("fuzz_"):-len(".py")]
                    for f in glob.glob(os.path.join(_fuzz_dir, "fuzz_*.py")))
_fuzz_readme = open(os.path.join(_fuzz_dir, "README.md"), encoding="utf-8").read()
check("docs: the fuzz harnesses were actually found, so the next check lists some",
      len(_harnesses) >= 1, "glob matched nothing — the next check would pass vacuously")
check("docs: every fuzz harness is listed in tests/fuzz/README.md",
      _harnesses and all(("fuzz_%s.py" % t) in _fuzz_readme for t in _harnesses),
      "missing: %s" % [t for t in _harnesses if ("fuzz_%s.py" % t) not in _fuzz_readme])
_fuzz_wf = open(os.path.join(_root, ".github", "workflows", "fuzz.yml"), encoding="utf-8").read()
_matrix = re.search(r"target:\s*\[([^\]]+)\]", _fuzz_wf)
_matrix_targets = sorted(t.strip() for t in _matrix.group(1).split(",")) if _matrix else []
check("docs: the fuzz workflow matrix runs every harness", _matrix_targets == _harnesses,
      "matrix=%s harnesses=%s" % (_matrix_targets, _harnesses))
# ...and each harness's own module must be in the workflow's path filter, or a change to the code
# it tests does not trigger it. terminal.py (fuzz_console's target) was missing for exactly that
# reason.
#
# The expected path is DERIVED from where the module actually is, not written out here. These are
# inclusive `paths:` filters, so a stale entry doesn't fail the workflow — it silently stops
# triggering it, which is the same "quietly stops being maintained" failure this block exists to
# catch. Moving a module now either updates the filter or turns this red.
for _mod in ("ssh_manager.py", "system_ops.py", "panel/core/terminal.py"):
    _p = _modpath(_mod)
    _want = os.path.relpath(_p, _root).replace(os.sep, "/") + ("/**" if os.path.isdir(_p) else "")
    check("docs: the fuzz workflow watches %s (as '%s')" % (_mod, _want),
          ("'%s'" % _want) in _fuzz_wf, "not in fuzz.yml paths:")

# fuzz_console must feed render_colour — the renderer the LIVE console uses (_console_push,
# app._clean_console_text), and the one that int()-parses player-authored SGR — and hold its output
# to "no ESC but an SGR it wrote". It called only strip_escapes/render/render_line, none of which
# the console reaches. Imported with a stand-in atheris (the unit job has none installed), and its
# `terminal` swapped for a proxy on the harness module only, so the real module is never touched.
import contextlib as _fz_ctx
import types as _fz_types
_fz_fake = _fz_types.ModuleType("atheris")


class _FzFDP:
    def __init__(self, data):
        self._d = data

    def remaining_bytes(self):
        return len(self._d)

    def ConsumeUnicodeNoSurrogates(self, _n):
        return self._d.decode("utf-8", "replace")


_fz_fake.FuzzedDataProvider = _FzFDP
_fz_fake.instrument_imports = _fz_ctx.nullcontext
_fz_had = "atheris" in sys.modules
_fz_saved = sys.modules.get("atheris")
sys.modules["atheris"] = _fz_fake
try:
    _fz_spec = _ilu.spec_from_file_location("fz_console_unit", os.path.join(_fuzz_dir, "fuzz_console.py"))
    _fz = _ilu.module_from_spec(_fz_spec)
    _fz_spec.loader.exec_module(_fz)
    _fz_real_term = _fz.terminal

    def _fz_try(data):
        try:
            _fz.TestOneInput(data)
            return None
        except AssertionError as _e:
            return str(_e)

    _fz_line = "\x1b[1;31mred\x1b[0m \x1b[38;5;99mx\x1b[m tail\r\nnext \x1b]0;t\x07 \x1b[2K".encode()
    check("fuzz_console: a coloured console line passes the harness (positive control)",
          _fz_try(_fz_line) is None, repr(_fz_try(_fz_line)))

    class _FzTerm:
        def __init__(self, leak):
            self._leak = leak

        def __getattr__(self, n):
            return getattr(_fz_real_term, n)

        def render_colour(self, text):
            return self._leak + _fz_real_term.render_colour(text)

    for _fz_leak, _fz_what in (("\x1b]0;title\x07", "an OSC"), ("\x1b[2J", "a non-SGR CSI"),
                               ("\r", "a carriage return")):
        _fz.terminal = _FzTerm(_fz_leak)
        check("fuzz_console: %s leaking out of render_colour fails the harness" % _fz_what,
              (_fz_try(b"plain") or "").startswith("render_colour()"), repr(_fz_try(b"plain")))
    _fz.terminal = _FzTerm("\x1b[1;31m")
    check("fuzz_console: ...and the SGR render_colour writes itself does not",
          _fz_try(b"plain") is None, repr(_fz_try(b"plain")))
finally:
    if _fz_had:
        sys.modules["atheris"] = _fz_saved
    else:
        sys.modules.pop("atheris", None)

# ── ufw_allow_tailscale builds a VERB, and does not raise ─────────────────────────────────────
# It read `_run("ufw-allow-iface", [iface], timeout=15)` — _run's signature is
# (cmd, timeout=30, sudo=False, text=True), so the list went in as the positional `timeout` AND
# timeout=15 came in by keyword: TypeError on every single call, 100% of the time. The route
# answered 500, and the two automatic callers in tailscale_integration (after `tailscale up`, and
# during Serve setup) swallow exceptions — so the guard whose whole purpose is "don't let UFW lock
# you out of your own tailnet" had silently not run since the verb conversion.
_uat_calls = []
_uat_saved = (SO._run_verb, SO.detect_tailscale_interface)
try:
    SO.detect_tailscale_interface = lambda: "tailscale0"
    SO._run_verb = lambda verb, args=(), timeout=30, merge_stderr=True: (
        _uat_calls.append((verb, list(args))), ("", "", 0))[1]
    _uat_ok, _uat_msg = SO.ufw_allow_tailscale()
    check("ufw_allow_tailscale: does not raise (it used to TypeError on every call)", _uat_ok is True,
          str(_uat_msg))
    check("ufw_allow_tailscale: goes through the verb table, not a shell string",
          _uat_calls == [("ufw-allow-iface", ["tailscale0"])], str(_uat_calls))
finally:
    SO._run_verb, SO.detect_tailscale_interface = _uat_saved
# ...and the verb it names really exists, so a rename cannot leave it calling a dead one.
check("ufw_allow_tailscale: the verb it calls is in the table",
      "ufw-allow-iface" in _privmod.verbs())

# ── X-Forwarded-Prefix is only believed from a proxy we have reason to trust ──────────────────
# PrefixMiddleware read the header unconditionally, on every request, with the panel able to bind
# 0.0.0.0. SCRIPT_NAME is what every url_for() and every outgoing Location is built from, so any
# client could rewrite the links in its own response — including to a protocol-relative "//host".
# auth.client_ip() has always applied exactly this rule to X-Forwarded-For; this brings the other
# forwarded header in line.
from panel.core import middleware as _mw
# ...and the middleware must actually CONSULT it — the helper passing on its own proves nothing
# if __call__ still reads the header unconditionally.
_mw_src = _modsrc("middleware")
_mw_call = _mw_src[_mw_src.index("def __call__"):]
check("prefix header: __call__ gates the header read on _may_trust_header",
      "_may_trust_header" in _mw_call
      and _mw_call.index("_may_trust_header") < _mw_call.index("if not prefix"))
# Loopback is not enough: any local account can dial it. The header is believed only when the
# operator has declared a reverse proxy with trust_proxy (_may_trust_header reads nothing else), so
# every peer, loopback included, reads False without it.
for _ra, _cfg, _want in (("127.0.0.1", {}, False), ("::1", {}, False),
                         ("203.0.113.7", {}, False), ("10.1.2.3", {}, False),
                         ("", {}, False),
                         ("203.0.113.7", {"trust_proxy": True}, True)):
    check("prefix header: REMOTE_ADDR=%r trust_proxy=%s -> trusted=%s"
          % (_ra, bool(_cfg.get("trust_proxy")), _want),
          _mw.PrefixMiddleware._may_trust_header({"REMOTE_ADDR": _ra}, _cfg) is _want)

# A Location is "already prefixed" only when it is the prefix itself or a path UNDER it. The test
# was `v.startswith(prefix)`, which is also true of a path that merely shares the first characters:
# with the panel mounted at /panel, a redirect to /panelserver read as already-prefixed and was
# sent out unchanged, pointing outside the mount — a 404 for the user, and the one thing this
# middleware exists to prevent.
class _MwStart:
    def __init__(self):
        self.headers = None

    def __call__(self, status, headers, *a):
        self.headers = headers


def _mw_location(loc, prefix="/panel"):
    """The Location header a response carries after the middleware has rewritten it.

    load_config is stubbed for the call. __call__ resolves the mount as
    X-Forwarded-Prefix -> cfg["tailscale_mount"] -> the constructor argument, so the constructor
    argument is the LAST resort — and this helper used to say the opposite ("so the mount comes
    from the constructor argument"), which was true only on a machine with no mount configured.

    That made these four checks read the HOST's config.json. Green on CI and on a dev box, four
    failures on any real deployment served over a Tailscale mount — found by running this suite on
    the test VPS, where tailscale_mount is "/lgsm" and every expected "/panel/..." came back
    "/lgsm/...". A unit test has to mean the same thing on every machine."""
    _sr = _MwStart()

    def _app(_environ, start_response):
        start_response("302 FOUND", [("Location", loc)])
        return [b""]

    _mid = _mw.PrefixMiddleware(_app, prefix)
    _o_lc = _mw.load_config
    try:
        _mw.load_config = lambda: {}
        # Loopback + no X-Forwarded-Prefix + no configured mount, so the constructor argument is
        # what is under test.
        _mid({"REMOTE_ADDR": "127.0.0.1", "PATH_INFO": "/", "wsgi.url_scheme": "http"}, _sr)
    finally:
        _mw.load_config = _o_lc
    return dict(_sr.headers).get("Location")

eq("prefix: a path UNDER the mount is left alone", _mw_location("/panel/servers"), "/panel/servers")
eq("prefix: the mount itself is left alone", _mw_location("/panel"), "/panel")
eq("prefix: an unprefixed path gets the mount", _mw_location("/servers"), "/panel/servers")
eq("prefix: a path that merely STARTS WITH the mount is a different path, and gets prefixed",
   _mw_location("/panelserver"), "/panel/panelserver")


def _mw_location_cfg(loc, cfg, prefix="/panel"):
    """Same, but with a CONFIG the middleware will read."""
    _sr = _MwStart()

    def _app(_environ, start_response):
        start_response("302 FOUND", [("Location", loc)])
        return [b""]

    _mid = _mw.PrefixMiddleware(_app, prefix)
    _o_lc = _mw.load_config
    try:
        _mw.load_config = lambda: cfg
        _mid({"REMOTE_ADDR": "127.0.0.1", "PATH_INFO": "/", "wsgi.url_scheme": "http"}, _sr)
    finally:
        _mw.load_config = _o_lc
    return dict(_sr.headers).get("Location")


# The precedence nothing asserted, which is how the helper's wrong claim survived: a CONFIGURED
# mount beats the constructor argument. Asserting it makes the dependency visible instead of
# turning up as four failures on someone's real install.
eq("prefix: a configured tailscale_mount OUTRANKS the constructor argument",
   _mw_location_cfg("/servers", {"tailscale_mount": "/lgsm"}), "/lgsm/servers")
eq("prefix: ...and a mount of '/' is not a mount, so the argument stands",
   _mw_location_cfg("/servers", {"tailscale_mount": "/"}), "/panel/servers")
eq("prefix: ...and no mount key at all leaves the argument in charge",
   _mw_location_cfg("/servers", {}), "/panel/servers")

# ── The installer refreshes the root-owned helper on an UPDATE, not only a fresh install ──────
# The helper/db_maintenance/panel.conf/installer block used to sit AFTER the update path's
# `exit 0`, so every update — in-panel self-update, the CI auto-deploy, a plain re-run — shipped
# new code against whatever helper first landed on the host. The verb table grows most releases and
# a stale helper answers a new verb with `unknown verb` + rc 2 and no fallback, so the feature
# behind it stopped working with no message anywhere. The grant was never re-evaluated either.
_inst = open(os.path.join(_root, "install.sh"), encoding="utf-8").read()
check("install.sh: the root-owned tools are installed by a FUNCTION, callable from both paths",
      "install_root_tools() {" in _inst and "write_sudoers_grant() {" in _inst)
_upd = _inst[_inst.index("if [[ \"${IS_UPDATE}\" -eq 1 ]]; then"):]
# The FULL update path only: from its fetch to the rollback. The already-up-to-date branch comes first
# in the IS_UPDATE block and runs install_root_tools and write_sudoers_grant too, and its 8-space
# `exit 0` held a 4-space one as a substring, so a cut from the top of the block passed all three
# with the full path's own lines gone (review 1118 T4).
_upd_body = _upd[_upd.index("\n    fetch_code\n    _CODE_FETCHED=1"):_upd.index("    # ── Health check FAILED")]
check("install.sh: the UPDATE path refreshes the root-owned helper before restarting the service",
      re.search(r"^    install_root_tools$", _upd_body, re.M) is not None
      and _upd_body.index("install_root_tools") < _upd_body.index('info "[5/6] Starting the service'))
check("install.sh: the UPDATE path also re-evaluates the sudoers grant",
      re.search(r"^\s*(?:\[\[[^\n]*\]\]\s*&&\s*)?write_sudoers_grant$", _upd_body, re.M) is not None)
_upd_ok = _upd_body[_upd_body.index("    if health_check; then\n"):]
check("install.sh: the update path still exits before the fresh-install steps (its health-passed branch "
      "ends in `exit 0`)", re.search(r"^        exit 0$", _upd_ok, re.M) is not None, _upd_ok[-300:])
# The root-owned installer copy must come from the COMMIT, not from the working tree (which the
# panel user owns) and not from "$0" (the documented quick install is `curl … | bash`, where "$0"
# is the shell — an older form copied /usr/bin/bash into place). SCRIPT_PATH survives only as the
# fallback for a tree with no install.sh in it, and the shebang test is what keeps bash out.
check("install.sh: the root-owned installer copy is staged from the commit",
      "stage_root_source install.sh install.sh" in _inst)
check("install.sh: ...with SCRIPT_PATH only as a fallback, still shebang-checked",
      '${SCRIPT_PATH}' in _inst and "head -n1 \"${_istage}\" | grep -q '^#!.*sh'" in _inst)

# ── Disabling Tailscale Serve removes the mount it is actually ON ─────────────────────────────
# disableServe() hardcoded mount:'/'. `tailscale serve --remove /` exits 0 on a node whose mapping
# is at /lgsm-panel, so the panel reported success, cleared tailscale_setup_done and
# tailscale_mount, and left Serve running — with PrefixMiddleware then no longer prefixing URLs
# for a panel still served under the prefix.
_ts_tpl = open(os.path.join(_root, "panel", "templates", "tailscale.html"), encoding="utf-8").read()
# The handlers live in tailscale.js (the template only loads it): read there, a hardcoded mount put
# back could never turn this red.
_ts_js = open(os.path.join(_root, "panel", "static", "js", "tailscale.js"), encoding="utf-8").read()
check("tailscale.js: disableServe does not hardcode the mount; it sends the button's",
      "action: 'disable', mount: '/'" not in _ts_js and "action: 'disable', mount: mount" in _ts_js
      and "js/tailscale.js" in _ts_tpl)
check("tailscale.html: the Mount Point field shows the route's default mount, not a fixed /",
      "value=\"{{ serve_default_mount }}\"" in _ts_tpl)
# The template reads two names only the route supplies; Jinja renders a forgotten one as a silent
# Undefined. So the route is held to passing them, by AST.
import ast as _ts_ast                                                              # noqa: E402
from panel.routes import tailscale as _ts_routes                                   # noqa: E402
_ts_rt_src = open(os.path.join(_root, "panel", "routes", "tailscale.py"), encoding="utf-8").read()
_ts_page_fn = next(n for n in _ts_ast.walk(_ts_ast.parse(_ts_rt_src))
                   if isinstance(n, _ts_ast.FunctionDef) and n.name == "tailscale_page")
_ts_rt_kw = {k.arg for n in _ts_ast.walk(_ts_page_fn) if isinstance(n, _ts_ast.Call)
             and getattr(n.func, "id", "") == "render_template" for k in n.keywords}
check("tailscale page: the route passes panel_routes and serve_default_mount to the template",
      {"panel_routes", "serve_default_mount"} <= _ts_rt_kw, repr(sorted(_ts_rt_kw)))
# Recommended Access built its direct URLs as http:// while the panel serves self-signed TLS by
# default. Both routes that ask for the suggestion now say which scheme the panel is serving.
_ts_sbb_calls = [n for n in _ts_ast.walk(_ts_ast.parse(_ts_rt_src)) if isinstance(n, _ts_ast.Call)
                 and getattr(n.func, "attr", "") == "suggest_best_bind"]
check("tailscale routes: every suggest_best_bind call passes the panel's scheme",
      len(_ts_sbb_calls) == 2 and all("scheme" in {k.arg for k in c.keywords} for c in _ts_sbb_calls),
      "%d call(s)" % len(_ts_sbb_calls))
_ts_eh = _ts_routes._effective_https
try:
    _ts_routes._effective_https = lambda cfg: True
    _ts_s1 = _ts_routes._panel_scheme({})
    _ts_routes._effective_https = lambda cfg: False
    _ts_s2 = _ts_routes._panel_scheme({})
finally:
    _ts_routes._effective_https = _ts_eh
eq("tailscale routes: the scheme follows whether the panel terminates its own TLS", (_ts_s1, _ts_s2),
   ("https", "http"))
# Enabling Serve at a mount another app holds REPLACES that app's mapping. The form offered "/"
# without looking; the setup wizard already moves the panel to /lgsm when "/" is taken.
_ts_grafana = type("I", (), {"serve_config": {"services": [{"url": "https://h.ts.net", "routes": [
    {"mount": "/", "target": "http://127.0.0.1:3000"}]}]}})()
eq("tailscale page: Enable does not offer a '/' another app already holds",
   _ts_routes._serve_default_mount(_ts_grafana, {}, 5000), "/lgsm")
_ts_panel_root = type("I", (), {"serve_config": {"services": [{"url": "https://h.ts.net", "routes": [
    {"mount": "/", "target": "http://127.0.0.1:5000"}]}]}})()
eq("tailscale page: ...while a '/' that is the panel's own, or free, stays '/' (control)",
   (_ts_routes._serve_default_mount(_ts_panel_root, {}, 5000),
    _ts_routes._serve_default_mount(type("I", (), {"serve_config": {}})(), {}, 5000)), ("/", "/"))

# The Serve card, RENDERED rather than grepped. Both defects below live in what the page says for
# a given state, and a substring gate cannot tell a branch from the comment that explains it.
from jinja2 import Environment as _TsEnv                                          # noqa: E402
_ts_card = _ts_tpl[_ts_tpl.index("<!-- Serve Config Status -->"):
                   _ts_tpl.index("<!-- Peers List -->")]
check("tailscale.html: the Serve card was isolated for the checks below",
      "Serve Configuration" in _ts_card and "disableServe" in _ts_card,
      "the card markers moved — re-point this gate, it is measuring nothing")


class _TsUser(object):
    is_superadmin = True


class _TsInfo(object):
    """Only the attributes the card reads. A dataclass field that does not exist is Jinja's
    Undefined (silently falsy), which is exactly the trap the unreadable flag has to survive."""

    def __init__(self, **kw):
        self.running, self.serve_config, self.serve_unreadable = True, {}, False
        self.__dict__.update(kw)


_ts_tmpl = _TsEnv(autoescape=True).from_string(_ts_card)
_ts_svc = {"url": "https://host.example.ts.net", "funnel": False,
           "routes": [{"mount": "/panel", "target": "http://127.0.0.1:5000"}]}


def _ts_card_html(info, config=None):
    # panel_routes as the route computes it, from the host's config and the panel's port.
    from panel.ops import tailscale_integration as _ts_ti
    return _ts_tmpl.render(info=info, config=config or {}, current_user=_TsUser(),
                           panel_routes=_ts_ti.panel_serve_routes(info.serve_config, 5000))


# ...the mount the Disable button carries is the one the HOST reported, not the panel's
# recollection of one it set. config.tailscale_mount is empty for any mapping the panel did not
# create — an operator who ran `tailscale serve --bg --set-path /panel` by hand — and the button is
# shown for those too, so `or '/'` put back the exact value the comment above it forbids:
# `--remove /` exits 0 because removing an absent root mapping is not an error, so the toast said
# the mapping was removed, the audit row recorded a success, tailscale_setup_done was cleared, and
# Serve went on publishing the panel at /panel while the table beside the button still showed it.
_ts_by_hand = _ts_card_html(_TsInfo(serve_config={"services": [_ts_svc]}))
check("tailscale.html: Disable sends the mount the host reported, not a fallback '/'",
      'data-mount="/panel"' in _ts_by_hand,
      "the page displays /panel and the button would ask the host to remove something else")
_ts_disagree = _ts_card_html(_TsInfo(serve_config={"services": [_ts_svc]}),
                             {"tailscale_mount": "/lgsm"})
check("tailscale.html: ...and the page's own value wins over a stale stored one",
      'data-mount="/panel"' in _ts_disagree and 'data-mount="/lgsm"' not in _ts_disagree,
      "the stored mount is sent while the table renders a different one")
_ts_stored_only = _ts_card_html(
    _TsInfo(serve_config={"services": [{"url": "https://h.ts.net", "funnel": False, "routes": []}]}),
    {"tailscale_mount": "/lgsm", "tailscale_setup_done": True})
check("tailscale.html: ...with the stored mount still the fallback when no route came back",
      'data-mount="/lgsm"' in _ts_stored_only, _ts_stored_only[:200])
# ...and "the host reported" means the route that proxies the PANEL. It was services[0].routes[0],
# and Tailscale lists "/" first: where another app holds "/" and the panel sits at /lgsm, Disable
# targeted the other app.
_ts_shared = _ts_card_html(_TsInfo(serve_config={"services": [
    {"url": "https://host.example.ts.net", "funnel": True, "routes": [
        {"mount": "/", "target": "http://127.0.0.1:3000"},
        {"mount": "/lgsm", "target": "https+insecure://127.0.0.1:5000"}]}]}))
check("tailscale.html: Disable carries the panel's mount, not another app's '/' listed first",
      'data-mount="/lgsm"' in _ts_shared and 'data-mount="/"' not in _ts_shared,
      repr([ln.strip() for ln in _ts_shared.splitlines() if "data-mount" in ln]))
_ts_other_only = _ts_card_html(_TsInfo(serve_config={"services": [
    {"url": "https://host.example.ts.net", "funnel": False, "routes": [
        {"mount": "/", "target": "http://127.0.0.1:3000"}]}]}))
check("tailscale.html: ...and a node serving only another app offers no Disable at all",
      'data-action="disableServe"' not in _ts_other_only,
      repr([ln.strip() for ln in _ts_other_only.splitlines() if "data-mount" in ln]))

# ...and an unread Serve config is not announced as "nothing is configured". serve_config is {} for
# both "nothing is published" and "`tailscale serve status` was refused" (the panel's account is
# not the tailscale operator), and the card stated the first as a fact — on a page that was itself
# being served over the very mapping it was reporting as absent.
_ts_denied = _ts_card_html(_TsInfo(serve_unreadable=True))
check("tailscale.html: a Serve config the panel could not read is not reported as empty",
      "No Serve routes configured yet." not in _ts_denied and "couldn't read" in _ts_denied,
      " ".join(_ts_denied.split())[-160:])
_ts_none = _ts_card_html(_TsInfo())
check("tailscale.html: ...while a host that answered with none still says so (positive control)",
      "No Serve routes configured yet." in _ts_none and "couldn't read" not in _ts_none,
      " ".join(_ts_none.split())[-160:])
# The flag is read the UNREADABLE way round on purpose: a TailscaleInfo without it leaves Jinja an
# Undefined, which is silently falsy — so a missing flag has to fall back to the positive wording,
# never to telling every healthy host its Serve config could not be read.


class _TsInfoOld(object):
    running, serve_config = True, {}


check("tailscale.html: ...and an info object with no flag at all keeps the positive wording",
      "No Serve routes configured yet." in _ts_card_html(_TsInfoOld()),
      "a forgotten attribute would tell every host its Serve config is unreadable")
_ts_down = _ts_card_html(_TsInfo(running=False, serve_unreadable=True))
check("tailscale.html: ...and a stopped daemon still reads as stopped, not as unreadable",
      "Tailscale is not running." in _ts_down, " ".join(_ts_down.split())[-160:])
# The Accept Routes row: RouteAll, which is None when the prefs could not be read — and that is
# not "No". (The row used to print the TUN flag as if it were this.)
_ts_nd = _TsEnv(autoescape=True).from_string(_ts_tpl[_ts_tpl.index("<!-- Node Details -->"):
                                                     _ts_tpl.index("<!-- Peer Reachability Checker -->")])


def _ts_ar_row(v):
    _h = _ts_nd.render(info=_TsInfo(accept_routes=v, funnel_enabled=False, tailscale_ips=[]),
                       ts_detail=True)
    return " ".join(_h[_h.index("Accept Routes"):].split("</tr>")[0].split())


check("tailscale.html: unreadable prefs show Accept Routes as unknown, not 'No'",
      "No" not in _ts_ar_row(None) and "Yes" not in _ts_ar_row(None), _ts_ar_row(None))
check("tailscale.html: ...while a read pref says Yes / No (control)",
      "Yes" in _ts_ar_row(True) and "No" in _ts_ar_row(False)
      and "Yes" not in _ts_ar_row(False), "%s | %s" % (_ts_ar_row(True), _ts_ar_row(False)))
# Both serve handlers take the clicked button; enableServe used the implicit global `event`.
check("tailscale.js: enableServe/disableServe receive @self rather than reading global event",
      "event.target" not in "\n".join(_l for _l in _ts_js.splitlines() if not _l.lstrip().startswith("//"))
      and "function enableServe(btn)" in _ts_js and "function disableServe(btn)" in _ts_js
      and all(("""data-action="%s" data-args='["@self"]'""" % _h) in _ts_tpl for _h in ("enableServe", "disableServe")))

# ── Vendored front-end libraries match their manifest ─────────────────────────────────────────
# panel/static/vendor/ holds ~650KB of third-party browser code: Bootstrap, its icons, Chart.js and the
# Socket.IO client. Nothing was managing any of it — Dependabot reads pip and github-actions, there
# is no package.json, and no scanner looks inside a minified bundle. The result was that Bootstrap's
# JS sat at 5.3.0 while its CSS was 5.3.3 for months with nothing able to notice.
#
# panel/static/vendor/VERSIONS.md is the manifest. This asserts it is true: every listed file exists, and
# the version recorded for it is the version in that file's own banner comment. A bump is then a
# deliberate edit to both, and a silent swap fails the build.
_vendor_dir = os.path.join(_root, "panel", "static", "vendor")
_manifest = os.path.join(_vendor_dir, "VERSIONS.md")
check("vendor: the manifest exists", os.path.isfile(_manifest))
if os.path.isfile(_manifest):
    _rows = re.findall(r"^\|\s*([^|]+?)\s*\|\s*([0-9][0-9.]*)\s*\|\s*`([^`]+)`\s*\|",
                       open(_manifest, encoding="utf-8").read(), re.M)
    check("vendor: the manifest lists every vendored library", len(_rows) >= 5,
          "found %d rows" % len(_rows))
    # Every vendored .js/.css must appear in the manifest — a new one cannot be added unlisted.
    _on_disk = set()
    for _dirpath, _dirnames, _filenames in os.walk(_vendor_dir):
        for _fn in _filenames:
            if _fn.endswith((".js", ".css")):
                _on_disk.add(os.path.relpath(os.path.join(_dirpath, _fn), _vendor_dir))
    _listed = {r[2] for r in _rows}
    check("vendor: no vendored file is missing from the manifest",
          not (_on_disk - _listed), "unlisted: %s" % sorted(_on_disk - _listed))
    _bad = []
    for _name, _ver, _rel in _rows:
        _path = os.path.join(_vendor_dir, _rel)
        if not os.path.isfile(_path):
            _bad.append("%s: file missing (%s)" % (_name, _rel))
            continue
        # The banner comment is in the first few hundred bytes of every one of these builds.
        with open(_path, encoding="utf-8", errors="replace") as _fh:
            _head = _fh.read(600)
        if _ver not in _head:
            _found = re.search(r"v?(\d+\.\d+\.\d+)", _head)
            _bad.append("%s: manifest says %s, file says %s"
                        % (_name, _ver, _found.group(1) if _found else "?"))
    check("vendor: every file is the version the manifest records", not _bad, "; ".join(_bad))
    # Bootstrap ships its JS and CSS as one release but they are vendored as two files, so they
    # can drift — and did, 5.3.0 JS against 5.3.3 CSS, for months. They were API-compatible so
    # nothing looked broken, which is exactly why nobody caught it. Require them to agree.
    _js = [r for r in _rows if r[0].strip() == "Bootstrap (JS)"]
    _css = [r for r in _rows if r[0].strip() == "Bootstrap (CSS)"]
    check("vendor: Bootstrap's JS and CSS are the same release",
          _js and _css and _js[0][1] == _css[0][1],
          "JS %s vs CSS %s — they ship together and must be vendored together"
          % (_js[0][1] if _js else "?", _css[0][1] if _css else "?"))

# ── One key, one section file ─────────────────────────────────────────────────────────────────
# i18n.catalog() merges panel/translations/<lang>/*.json in sorted FILENAME order, last write wins. That
# order is alphabetical accident, not a decision — so a key present in two files has its translation
# chosen by which file happens to sort later. Three dashboard tile labels were in two files each,
# and two of those pairs DISAGREED: "Players Online" was both "Jugadores conectados" (common.json)
# and "Jugadores en línea" (servers.json), with servers.json winning purely on the "s".
#
# Duplicates are banned outright rather than only conflicting ones: an identical duplicate is the
# state a conflicting one starts from, and the fix for both is the same — put the key in one file.
_i18n_dir = os.path.join(_root, "panel", "translations")
# The sweeps below are all "no bad key anywhere". Fed an empty catalog every one of them passes —
# two empty sets compare equal, `not {}` is True, and a missing-keys diff over nothing is empty.
# Measured by pointing tools/i18n_scan's globs at "*.MUTATED": the suite reported 1888/1888 with
# all three i18n gates green, having scanned zero files. Floors, not inventories.
_i18n_seen = {_l: len(glob.glob(os.path.join(_i18n_dir, _l, "*.json"))) for _l in ("es", "fr")}
check("sweep: the panel/translations/ scan found catalog files to read",
      all(_n >= 4 for _n in _i18n_seen.values()),
      "%s — every i18n gate below would pass vacuously" % _i18n_seen)
for _lang in ("es", "fr"):
    _homes = {}
    for _f in sorted(glob.glob(os.path.join(_i18n_dir, _lang, "*.json"))):
        for _k in json.load(open(_f, encoding="utf-8")):
            _homes.setdefault(_k, []).append(os.path.basename(_f))
    _dupes = {_k: _v for _k, _v in _homes.items() if len(_v) > 1}
    check("i18n (%s): every key lives in exactly one section file" % _lang, not _dupes,
          "; ".join("%r in %s" % (_k, _v) for _k, _v in list(_dupes.items())[:3]))
# ...and the two languages must cover the same keys, or one of them silently falls back to English
# for a phrase the other translates.
_i18n_keys = {}
for _lang in ("es", "fr"):
    _ks = set()
    for _f in glob.glob(os.path.join(_i18n_dir, _lang, "*.json")):
        _ks |= set(json.load(open(_f, encoding="utf-8")))
    _i18n_keys[_lang] = _ks
check("i18n: es and fr translate the same set of keys",
      _i18n_keys["es"] == _i18n_keys["fr"],
      "es-only=%s fr-only=%s" % (sorted(_i18n_keys["es"] - _i18n_keys["fr"])[:3],
                                 sorted(_i18n_keys["fr"] - _i18n_keys["es"])[:3]))

# ── Every user-visible template string is actually IN the catalog ─────────────────────────────
# Nothing in a template is wrapped in t(). base.html hands the browser the catalog and walks the
# DOM, swapping any text node (and title/placeholder/aria-label) whose exact whitespace-collapsed
# text is a key. So a string is translated if and only if it appears in the catalog VERBATIM — and
# nothing failed, anywhere, when it didn't: the page just silently stayed English for a Spanish or
# French user. 313 of 961 strings (33%) were in that state when this gate was written, including
# every label on the Settings page and every Hide/Move control on server_detail.
#
# tools/i18n_scan reproduces the runtime walker's rules exactly rather than approximating them,
# because the two ways of being wrong are both bad: <code> and <pre> ARE skipped at runtime, so
# flagging `<code>sv_maxclients</code>` would demand a pointless translation, and an element's own
# data-no-i18n exempts its placeholder too.
#
# To satisfy this gate, either translate the string in BOTH languages, or — for a technical literal
# that must stay verbatim (a hostname, a hex colour, a brand name) — mark it data-no-i18n.
# tools/ on sys.path for this import ONLY, and the top-level name taken back out: left in place, it
# sat at sys.path[0] for every later part, and any import of a top-level name matching a file in
# tools/ got that file (part53 found it there, still, from here).
_i18n_path6, _i18n_mods6 = list(sys.path), set(sys.modules)
sys.path.insert(0, os.path.join(_root, "tools"))
try:
    import i18n_scan as _i18n_scan  # noqa: E402
finally:
    sys.path[:] = _i18n_path6
    for _i18n_m6 in set(sys.modules) - _i18n_mods6:
        del sys.modules[_i18n_m6]
# The scanner has its own globs, and proof B above was exactly those drifting while panel/templates/
# and panel/static/js/ were untouched. Assert it actually read something before trusting its answer.
_i18n_found, _ = _i18n_scan.scan_templates(os.path.join(_root, "panel", "templates"))
check("sweep: i18n_scan read the templates (its own globs can drift)",
      len(_i18n_found) >= 400,
      "%d translatable strings — the gates below would pass on an empty scan" % len(_i18n_found))
_i18n_js_seen = _i18n_scan.scan_js(os.path.join(_root, "panel", "static", "js"))
check("sweep: ...and the JS", len(_i18n_js_seen) >= 40,
      "%d strings — the JS catalog gate would pass on an empty scan" % len(_i18n_js_seen))
_i18n_gaps = _i18n_scan.missing("es",
                                template_dir=os.path.join(_root, "panel", "templates"),
                                translation_dir=_i18n_dir)
check("i18n: every translatable template string is in the catalog",
      not _i18n_gaps,
      "%d untranslated: %s" % (len(_i18n_gaps),
                               "; ".join("%r in %s" % (_k, ",".join(sorted(_v)))
                                         for _k, _v in sorted(_i18n_gaps.items())[:4])))

# ── ...and no string is welded to a {{ }} where no catalog entry could ever reach it ───────────
# The gate above asks whether a translatable string is IN the catalog. This one asks whether it
# could be used if it were. Jinja emits one contiguous text run, so `{{ n }} entr{{ 'y' if ... }}`
# reaches the browser as the single node "7 entries" — different for every request, matching no
# key, and no catalog entry can fix it; the template has to put the static half in its own
# element. Ten strings were in that state, so a Spanish or French user read "7 entries",
# "3 rules", "5 left" and "2 Source servers" in English on pages that were otherwise translated.
#
# A dynamic string that IS in the catalog is inert rather than broken — it is translated wherever
# it appears as a node of its own — so only the ones with no entry are failures.
_i18n_dyn_cat = _i18n_scan.load_catalog("es", translation_dir=_i18n_dir)
_, _i18n_dyn = _i18n_scan.scan_templates(os.path.join(_root, "panel", "templates"))
_i18n_unreachable = {_k: _v for _k, _v in _i18n_dyn.items() if _k not in _i18n_dyn_cat}
check("i18n: no translatable string is glued to a {{ }} with no catalog entry to reach it",
      not _i18n_unreachable,
      "%d unreachable — give the static half its own element: %s"
      % (len(_i18n_unreachable),
         "; ".join("%r in %s" % (_k, ",".join(sorted(_v)))
                   for _k, _v in sorted(_i18n_unreachable.items())[:4])))

# ...and the same for the strings the JAVASCRIPT builds. Toasts, confirm dialogs and JS-rendered
# labels go through the very same MutationObserver, so they are translated on identical terms —
# which is how the host Specs card came to show "Memory" in Spanish next to "Operating System" in
# English. The scanner only claims a literal that reads as whole prose and is not half of a
# concatenation (that kind reaches the DOM welded to per-request text and no key can match it);
# put `i18n-ignore` in a comment on the line to exempt one it gets wrong.
_i18n_js_gaps = _i18n_scan.missing_js(
    "es", js_dir=os.path.join(_root, "panel", "static", "js"), translation_dir=_i18n_dir)
check("i18n: every user-visible string in the JS is in the catalog",
      not _i18n_js_gaps,
      "%d untranslated: %s" % (len(_i18n_js_gaps),
                               "; ".join("%r in %s" % (_k, ",".join(sorted(_v)))
                                         for _k, _v in sorted(_i18n_js_gaps.items())[:4])))

# ── The Tailscale login URL is pinned the same way on both paths ──────────────────────────────
# `tailscale up` prints a login link that the panel renders into an href AND into the link text, on
# two pages. The charset is enforced by a grep running ON THE HOST BEING JOINED, so the panel has to
# re-check the whole string itself. ssh_manager's remote flow did (fullmatch); the panel-host twin in
# tailscale_integration tested only startswith, which accepts anything after the trusted prefix.
from panel.ops import tailscale_integration as _tsi
_tsi_src = _modsrc("tailscale_integration")
check("tailscale: the panel-host login-URL check is a fullmatch, not a prefix test",
      'startswith("https://login.tailscale.com/")' not in _tsi_src
      and "_priv.ts_login_url_re(control).fullmatch(line)" in _tsi_src)
# The pattern is per control server now (Tailscale's own, or a self-hosted one: part240), built by
# privileged.ts_login_url_re, which both flows call.
check("tailscale: both flows share ONE definition of the URL",
      "_priv.ts_login_url_re(control).fullmatch(line)" in _modsrc("panel/ops/ssh_manager/hosts.py")
      and _privmod.ts_login_url_re("-") is _privmod.TS_LOGIN_URL_RE)
_ts_good = "https://login.tailscale.com/a/0123456789abcdef"
check("tailscale: a real login URL is accepted",
      _privmod.TS_LOGIN_URL_RE.fullmatch(_ts_good) is not None)
for _ts_bad in (_ts_good + '"><img src=x>',            # the prefix test accepted this
                _ts_good + " and more",
                _ts_good + "?next=https://evil.example",
                "https://login.tailscale.com.evil.example/x",
                "https://login.tailscale.com/"):        # the path is required, not optional
    check("tailscale: %r is refused" % _ts_bad[:46],
          _privmod.TS_LOGIN_URL_RE.fullmatch(_ts_bad) is None)

# ── The peer check may not hand `ping` an option ──────────────────────────────────────────────
# `host` went straight from the request into ["ping", "-c", "1", "-W", "3", host]. There is no
# shell, so this is option injection rather than command injection — but argv[-1] starting with a
# dash is read by ping as a flag, and "the argument cannot be an option" is the rule
# privileged.USERNAME_RE and models._SHELL_IDENT_RE already apply for exactly this reason.
for _ph in ("100.64.1.2", "host.example.ts.net", "[fd7a:115c::1]", "192.168.1.10", "a-b.example"):
    check("peer host: %r accepted" % _ph, _tsi.valid_peer_host(_ph))
for _ph in ("-f", "--help", "-I eth0", "", "   ", "a;reboot", "$(id)", "a b", "x" * 300):
    check("peer host: %r refused" % _ph, not _tsi.valid_peer_host(_ph))
check("peer check: an invalid host is refused before ping runs, not pinged",
      _tsi.check_peer_reachability("-f") == {"reachable": False, "latency_ms": 0})

# ── _da() escapes the values it puts in a single-quoted attribute ─────────────────────────────
# _da builds `data-args='<json>'` for the delegated dispatcher. It escaped ' -> &#39; but left &
# alone, so a value containing the TEXT "&#39;" was decoded by the HTML parser into a real quote,
# closing the attribute early and turning the rest into further attributes on the tag. Reachable
# through a remote's name (SAFE_LABEL_RE blocks < > " ' ` \ but not &) -> REMOTE_NAME ->
# rebootNagRender. The CSP blocks the payload that would make it an XSS; the escaping is still wrong.
_panel_js = open(os.path.join(_root, "panel", "static", "js", "panel.js"), encoding="utf-8").read()
_da_src = _panel_js[_panel_js.index("window._da = function"):]
_da_src = _da_src[:_da_src.index("\n};")]
# The quote is matched as /\x27/ (the same character) because a bare ' inside a regex literal is
# read by Lizard, Codacy's complexity analyser, as a string opening that swallows the rest of the file.
_da_amp, _da_quote = _da_src.find("replace(/&/g, '&amp;')"), _da_src.find("replace(/\\x27/g, '&#39;')")
check("_da: ampersands are escaped in data-args", _da_amp >= 0)
# .find, not .index: a missing escape is the thing being tested for, and raising here would take
# the whole suite down with a ValueError instead of reporting one FAIL.
check("_da: ...before the single quotes, or & would re-escape the & of &#39;",
      _da_amp >= 0 and _da_quote >= 0 and _da_amp < _da_quote,
      "amp at %d, quote at %d" % (_da_amp, _da_quote))

# ── The uninstaller removes everything the installer put OUTSIDE the panel directory ──────────
# install.sh writes in five places beyond PANEL_DIR. uninstall.sh removed two of them, so a host
# that had "removed the panel" kept a root-owned helper tree, a weekly root cron still running
# `npm install -g` every Sunday, and a host-wide vm.swappiness change — while the script's own
# header and the README both described the removal as complete.
_uninst = open(os.path.join(_root, "panel", "install", "uninstall.sh"), encoding="utf-8").read()
# Mentioning a path is not removing it — the `if [ -f <path> ]` guard mentions it too. Collect the
# paths that actually appear as an argument to rm, so deleting the `rm` and keeping the guard (a
# very easy edit to make by accident) reads as the regression it is.
#
# The systemd unit is rm'd through "${UNIT_FILE}", which uninstall.sh sets from its own SYSTEM_UNIT
# literal — resolve that one variable rather than special-casing the two paths it stands for.
_sys_unit = re.search(r'SYSTEM_UNIT="([^"]+)"', _uninst)
_uninst_rm = set()
for _line in _uninst.splitlines():
    _cmd = _line.strip()
    # A removal may be prefixed with the sudo-when-not-root variable: the pieces install.sh writes
    # via `sudo` on a PER-USER install need the same to come back off, so those lines read
    # `${U_SUDO} rm -rf …`. Strip a leading variable expansion before the prefix test, or every
    # one of them reads as "not a removal" — which is how this gate first responded to the fix.
    _cmd = re.sub(r"^if\s+", "", _cmd)
    _cmd = re.sub(r"^\$\{[A-Za-z_][A-Za-z0-9_]*\}\s+", "", _cmd)
    _cmd = re.sub(r";\s*then\s*$", "", _cmd)
    if not _cmd.startswith("rm "):
        continue
    if _sys_unit:
        _cmd = _cmd.replace('"${UNIT_FILE}"', _sys_unit.group(1)).replace(
            '"${UNIT_FILE}.d"', _sys_unit.group(1) + ".d")
    _uninst_rm |= set(re.findall(r"/(?:etc|usr/local)/[A-Za-z0-9._/${}-]+", _cmd))


def _is_removed(path):
    """True when uninstall.sh rm's `path`, or a directory containing it."""
    return any(path == r or path.startswith(r.rstrip("/") + "/") for r in _uninst_rm)


for _path, _why in (
        ("/usr/local/lib/linuxgsm-panel", "the root-owned helper, db_maintenance, panel.conf and installer"),
        ("/etc/cron.d/lgsm-node-tools", "the weekly npm/gamedig root cron"),
        ("/etc/sysctl.d/99-linuxgsm-panel.conf", "the host-wide sysctl tuning"),
        ("/etc/sudoers.d/linuxgsm-panel", "the sudoers grant"),
        ("/usr/local/bin/linuxgsm-panel-recover", "the recovery command")):
    check("uninstall.sh rm's %s (%s)" % (_path, _why), _is_removed(_path),
          "rm targets: %s" % sorted(_uninst_rm))
check("uninstall.sh removes the systemd priority drop-in too", '"${UNIT_FILE}.d"' in _uninst)
# ...and the list above is derived, not remembered: whatever install.sh writes under /etc or
# /usr/local, the uninstaller has to rm. This is what makes the NEXT one impossible to forget.
_inst_src = open(os.path.join(_root, "install.sh"), encoding="utf-8").read()
_inst_paths = set(re.findall(r"/(?:etc|usr/local)/[A-Za-z0-9._/-]*linuxgsm[A-Za-z0-9._/-]*",
                             _inst_src))
_inst_paths |= set(re.findall(r"/etc/cron\.d/[A-Za-z0-9._-]+", _inst_src))
_inst_paths = {_p.rstrip("/") for _p in _inst_paths if _p.count("/") > 2}
_unremoved = sorted(_p for _p in _inst_paths if not _is_removed(_p))
# The scan above proves a path is rm'd SOMEWHERE in the file. It has no model of the `if
# [ "${MODE}" = "system" ]` guard, so for a long time it passed while three of those removals were
# unreachable on a per-user install — install.sh calls ensure_nodejs() and install_root_tools()
# unconditionally, before its own root/user split, and both use sudo when not root. So the paths
# that a user-mode install CREATES must be rm'd outside that branch.
# rindex, not index: uninstall.sh tests MODE earlier too (to print the service user in the
# summary), and splitting on the first occurrence puts the whole cleanup block on the wrong side
# — which is how this check first reported a fix that was already in place.
_uninst_cut = _uninst.rindex('if [[ "${MODE}" = "system" ]]; then')
# ...and after that branch's own closing `fi` (column 0): the root-owned directory is removed LAST,
# below the account's removal, so a stopped run keeps the uninstaller copy it is re-run from.
_uninst_sys_end = _uninst.find("\nfi\n", _uninst_cut)
_uninst_common = _uninst[:_uninst_cut] + (_uninst[_uninst_sys_end + 4:] if _uninst_sys_end > 0 else "")
_user_created = ["/usr/local/lib/linuxgsm-panel", "/etc/cron.d/lgsm-node-tools",
                 "/usr/local/bin/linuxgsm-panel-recover"]


def _rm_targets(text):
    """The paths this chunk of script actually passes to `rm` — MENTIONING one is not removing it.
    The `if [ -f <path> ]` guard names it too, and a first version of this check was satisfied by
    that guard alone: the removal moved back into the system-only branch and it still passed."""
    out = set()
    for _l in text.splitlines():
        _c = re.sub(r"^if\s+", "", _l.strip())
        _c = re.sub(r"^\$\{[A-Za-z_][A-Za-z0-9_]*\}\s+", "", _c)
        _c = re.sub(r";\s*then\s*$", "", _c)
        if _c.startswith("rm "):
            out |= set(re.findall(r"/(?:etc|usr/local)/[A-Za-z0-9._/${}-]+", _c))
    return out


_common_rm = _rm_targets(_uninst_common)
_only_system = [p for p in _user_created if p not in _common_rm]
check("uninstall.sh: what a PER-USER install creates is removed outside the system-only branch",
      not _only_system, "system-mode only: %s" % _only_system)

check("uninstall.sh accounts for every panel path install.sh writes outside PANEL_DIR",
      not _unremoved, "not removed: %s" % _unremoved)

# ── Dead CSS must not out-specify live CSS ────────────────────────────────────────────
# A "STAT CARDS" block held .stat-card / .stat-value / .empty-state* — used by no template and no
# script — and a SECOND .stat-label. Equal specificity, later in the file, so the dead rule beat the
# live .stat-label under "LIVE STAT TILES" and every stat tile rendered at .75rem/--text-muted
# instead of the .66rem/#8b98a5 that rule asks for. Unused rules are only harmless when they do not
# collide, which is why this checks the collision and not just the disuse.
_css_raw = open(os.path.join(_root, "panel", "static", "css", "panel.css"), encoding="utf-8").read()
_css = re.sub(r"/\*.*?\*/", "", _css_raw, flags=re.S)      # comments describe rules; they are not rules

# ── Every SGR code the server keeps has to be STYLED, or it is dropped in silence ──────────────
# Three layers have to agree and nothing made them: terminal.py's _SGR_ALLOWED decides which codes
# survive, server_detail.js emits `ansi-<code>` for every code it is handed, and panel.css decides
# what that class looks like. A code allowed by the first two with no rule in the third renders as
# PLAIN TEXT — no error, no warning, just the emphasis quietly gone.
#
# It had happened to nine of them: reverse video (7) and the whole bright-background range
# (100-107). Measured in a browser against the real stylesheet — .ansi-41 painted
# rgb(127,29,29) and .ansi-101 painted rgba(0,0,0,0).
#
# Derived from the allowlist rather than listed here, so widening _SGR_ALLOWED fails this until
# the rule exists.
from panel.core import terminal as _sgr_term  # noqa: E402
_sgr_css = {int(_m) for _m in re.findall(r"\.ansi-(\d+)\s*\{", _css_raw)}
# The codes that TURN SOMETHING OFF need no rule: the server applies them itself (39 and 49 strip
# the colour from the run) or they end a run, and the JS never emits a class for 0.
_SGR_RESETS = {0, 21, 22, 23, 24, 27, 29, 39, 49}
_sgr_unstyled = sorted(c for c in _sgr_term._SGR_ALLOWED if c not in _SGR_RESETS and c not in _sgr_css)
check("console: every SGR code the server keeps has a CSS rule", not _sgr_unstyled,
      "allowed and emitted but styled by nothing: %s" % _sgr_unstyled)
check("console: ...and no rule exists for a code the server strips",
      not sorted(c for c in _sgr_css if c not in _sgr_term._SGR_ALLOWED),
      "styled but never emitted: %s" % sorted(c for c in _sgr_css if c not in _sgr_term._SGR_ALLOWED))
# Reverse video is the one that cannot be a plain colour swap in CSS: currentColor paints the
# background with the run's own colour, and the glyphs need the console's background put back —
# through -webkit-text-fill-color, because `color` is what currentColor reads.
check("console: reverse video actually inverts rather than doing nothing",
      "background: currentcolor" in _css_raw.lower() and "-webkit-text-fill-color" in _css_raw,
      ".ansi-7 does not swap anything")


def _toplevel_class_rules(css):
    """Single-class selectors declared at the TOP level, i.e. outside any @media block.

    Media-query overrides re-declare .btn, .card-body and friends on purpose, so counting those as
    duplicates would flag the whole responsive section. Depth tracking is what separates the two."""
    out, depth, i = [], 0, 0
    while i < len(css):
        c = css[i]
        if c == "{":
            if depth == 0:
                head = css[:i].rsplit("}", 1)[-1].rsplit("{", 1)[-1].strip()
                m = re.fullmatch(r"(\.[A-Za-z][\w-]*)", head)
                if m:
                    out.append(m.group(1))
            depth += 1
        elif c == "}":
            depth = max(0, depth - 1)
        i += 1
    return out


# ── The console's timestamp gutter must not make its line taller ──────────────────────────────
# `.console-ts` is an inline-block with `overflow: hidden`, and per CSS an inline-block whose
# overflow is not `visible` takes its baseline from its BOTTOM MARGIN EDGE instead of from its last
# line box. It therefore hangs below the text beside it and the line box grows by a descender to
# fit: measured at 24.44px per stamped line against 18.72px for an unstamped one, which reads as
# ragged double-spacing wherever the two meet. Reported as "why is there like a extra space
# inbetween lines".
#
# `vertical-align` takes the gutter out of baseline alignment and the effect goes, rendering
# identically. This pins the PAIR, because either declaration alone is harmless and it is only
# together that they misbehave — so a later tidy that drops the vertical-align brings it back.
_cts = re.search(r"\.console-ts\s*\{([^}]*)\}", _css)
check("panel.css: the console timestamp gutter rule was found", _cts is not None,
      "no .console-ts rule — the check below would prove nothing")
_cts_body = _cts.group(1) if _cts else ""
check("panel.css: a clipped inline-block gutter also sets vertical-align, or it grows the line",
      not (re.search(r"overflow\s*:\s*(hidden|auto|scroll)", _cts_body)
           and "inline-block" in _cts_body)
      or re.search(r"vertical-align\s*:", _cts_body),
      "overflow on an inline-block moves its baseline to the bottom margin edge; without "
      "vertical-align every stamped console line is ~6px taller than an unstamped one")

_css_rules = _toplevel_class_rules(_css)
_dupe_rules = sorted({r for r in _css_rules if _css_rules.count(r) > 1})
check("panel.css: no single-class rule is declared twice at the top level",
      not _dupe_rules, "declared twice: %s" % _dupe_rules)
# The gate above only means something if it can see a duplicate at all — prove it counts the rules
# it is meant to (.stat-label is the one that was doubled, and is still there exactly once).
check("panel.css: ...and the scan really reads the file's rules",
      _css_rules.count(".stat-label") == 1 and len(_css_rules) > 60,
      "found %d top-level class rules" % len(_css_rules))
# ...and the dead selectors themselves are gone, with nothing in the UI asking for them.
_markup = "".join(open(_p, encoding="utf-8").read()
                  for _p in sorted(glob.glob(os.path.join(_root, "panel", "templates", "*.html")))
                  + sorted(glob.glob(os.path.join(_root, "panel", "static", "js", "*.js"))))
# Comments talk ABOUT class names ("shows an empty-state when nothing matches") without using them,
# so strip them first or the prose answers for the markup.
_markup = re.sub(r"<!--.*?-->|\{#.*?#\}|/\*.*?\*/", "", _markup, flags=re.S)
_markup = re.sub(r"^\s*//.*$", "", _markup, flags=re.M)
for _dead in ("stat-card", "stat-value", "empty-state"):
    check("panel.css: .%s is gone" % _dead,
          not re.search(r"\.%s[\w-]*\s*\{" % _dead, _css))
    check("...and nothing in the UI asks for .%s" % _dead, _dead not in _markup)


# ── A harness must not delete the developer's last database copy ──────────────────────────────
# Each of these refuses to run while data/panel.db EXISTS, and then cleans up after itself by
# unlinking what it created. panel.db.backup was not in the "already there, leave it alone" set,
# so it was unlinked every run — and it is not scratch: models._ensure_db_healthy keeps it as the
# rolling KNOWN-GOOD copy and restores from it when the live database is corrupt.
#
# The window is narrow and it is precisely the wrong one: the only state in which these run AND
# the backup exists is "panel.db is gone and this copy is the last one left".
import ast as _pe_ast
_PE_HARNESSES = ["tests/perf_budget_test.py", "tests/manage_test.py",
                 "tests/setup_wizard_test.py", "tests/input_validation_test.py",
                 "tools/perf_bench.py"]
_pe_bad, _pe_seen = [], 0
for _f in _PE_HARNESSES:
    _src = open(os.path.join(_root, _f), encoding="utf-8").read()
    _tree = _pe_ast.parse(_src)
    # The names the cleanup unlinks, and the names it treats as pre-existing.
    _pre = None
    for _n in _pe_ast.walk(_tree):
        if (isinstance(_n, _pe_ast.Assign) and len(_n.targets) == 1
                and getattr(_n.targets[0], "id", "") == "_PREEXISTING"):
            _pre = _pe_ast.get_source_segment(_src, _n.value) or ""
    if _pre is None:
        _pe_bad.append("%s has no _PREEXISTING at all" % _f)
        continue
    _pe_seen += 1
    for _guarded in ("panel.db.backup", "panel.db-wal", "panel.db-shm"):
        if _guarded in _src and _guarded not in _pre:
            _pe_bad.append("%s unlinks %s but does not protect a pre-existing one" % (_f, _guarded))
check("harnesses: none deletes a pre-existing panel.db.backup / WAL / SHM",
      not _pe_bad, "; ".join(_pe_bad[:4]))
check("harnesses: ...and the scan actually read all of them", _pe_seen == len(_PE_HARNESSES),
      "only inspected %d of %d" % (_pe_seen, len(_PE_HARNESSES)))

# ── recover.sh must not be pointed at another user's "panel" ──────────────────────────────────
# It runs as root during a lockout and scans /home/*/.config/systemd/user/ for a unit, reading
# WorkingDirectory out of it. /home/* is one directory PER LOCAL USER, and the panel creates a
# Linux account per game server (useradd -m), so those homes exist by design — anyone with code
# execution as a game server can plant a unit there. The scan took the FIRST match and broke, and
# glob order is alphabetical, so "aaaserver" beat "ubuntu" and `sudo linuxgsm-panel-recover` ran
# their manage.py and was handed the new superadmin password the operator was typing.
#
# Driven by RUNNING the real script against a sandbox /home (PANEL_RECOVER_HOMES), not by grepping
# it — the property is which install it picks, and only running it can answer that.
import subprocess as _rv_sub
import tempfile as _rv_tmp

_rv_root = _rv_tmp.mkdtemp(prefix="recover-homes-")


def _rv_plant(user, dirname):
    """A per-user install: a unit naming `dirname`, and a manage.py in it."""
    _unit_dir = os.path.join(_rv_root, user, ".config", "systemd", "user")
    os.makedirs(_unit_dir, exist_ok=True)
    _panel = os.path.join(_rv_root, user, dirname)
    os.makedirs(_panel, exist_ok=True)
    open(os.path.join(_panel, "manage.py"), "w").close()
    with open(os.path.join(_unit_dir, "linuxgsm-panel.service"), "w", encoding="utf-8") as _fh:
        _fh.write("WorkingDirectory=%s\n" % _panel)
    return _panel


def _rv_run():
    """recover.sh with the WHOLE of its detection pointed at the sandbox, and list-users keeping
    it read-only.

    All three inputs, not just the scan. recover.sh consults the system unit, then the user unit,
    then the /home scan — so on a host that really has a panel unit installed the first branch won
    and these checks silently exercised something they were not written for. Measured on a
    deployed host: recover.sh answered "Using <the test's own directory> (service user lgsmpanel)",
    mixing a directory from one branch with a service user from another, and the ambiguity checks
    below failed for a reason that had nothing to do with ambiguity. PANEL_DIR is cleared too: it
    outranks every branch, and inheriting a stray one from the environment would skip detection
    entirely."""
    _env = {k: v for k, v in os.environ.items() if k != "PANEL_DIR"}
    _env.update({"PANEL_RECOVER_HOMES": _rv_root,
                 "PANEL_RECOVER_SYSTEM_UNIT": os.path.join(_rv_root, "_no_system_unit"),
                 "PANEL_RECOVER_USER_UNIT": os.path.join(_rv_root, "_no_user_unit"),
                 "HOME": os.path.join(_rv_root, "_nohome")})
    return _rv_sub.run(["bash", os.path.join(_root, "panel", "install", "recover.sh"), "list-users"],
                       capture_output=True, text=True, timeout=60, env=_env)


_rv_real = _rv_plant("ubuntu", "linuxgsm-panel")
_rv_evil = _rv_plant("aaaserver", "evil")
_rv_two = _rv_run()
check("recover.sh: two candidate installs is a refusal, not a silent pick",
      _rv_two.returncode == 1 and "Refusing to guess" in _rv_two.stderr,
      "rc=%d err=%r" % (_rv_two.returncode, _rv_two.stderr[-200:]))
check("recover.sh: ...and it never chose the alphabetically-first one",
      _rv_evil not in (_rv_two.stdout + _rv_two.stderr).split("Using ")[-1].split("\n")[0],
      "it announced %r" % (_rv_two.stderr[-200:],))
check("recover.sh: the refusal NAMES both, so the operator can tell them apart",
      _rv_real in _rv_two.stderr and _rv_evil in _rv_two.stderr,
      _rv_two.stderr[-300:])

# Positive control: ONE candidate is still found and used without complaint — otherwise this gate
# passes just as well against a script that refuses everything and helps nobody.
_shutil.rmtree(os.path.join(_rv_root, "aaaserver"))
_rv_one = _rv_run()
check("recover.sh: a single install is still located (positive control)",
      "Refusing to guess" not in _rv_one.stderr and _rv_real in _rv_one.stderr,
      "rc=%d err=%r" % (_rv_one.returncode, _rv_one.stderr[-200:]))
check("recover.sh: ...and it says which install it is driving, before any password is typed",
      ("Using %s" % _rv_real) in _rv_one.stderr, _rv_one.stderr[-200:])
_shutil.rmtree(_rv_root, ignore_errors=True)

# ── Every part file must actually be RUN ──────────────────────────────────────────────────────
# ── a negative sentinel must be paired with its positive one ─────────────────────────────────
# The probes in this codebase are `cmd && echo 'FOUND' || echo 'NOTFOUND'`, and a caller that
# tests only the NEGATIVE token inverts its answer on an EMPTY read: `"NOTFOUND" not in ""` is
# True. run_command returns ("", "...timed out", -1) rather than raising for the local and
# Tailscale transports, so "" is the ordinary unreachable case, not an exotic one.
#
# Three sites read that way at once: a Tailscale check that called an unreachable host
# "installed", an interface probe that named an interface it never saw, and a bootstrap `id`
# probe that said the account already existed and therefore SKIPPED creating it. The fourth site
# was already correct and is the idiom: `"NOTEXISTS" not in idout and "EXISTS" in idout`.
import ast as _sent_ast
_sent_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_sent_bad, _sent_seen = [], 0
for _dirpath, _dirnames, _filenames in os.walk(os.path.join(_sent_root, "panel")):
    _dirnames[:] = [_d for _d in _dirnames if _d != "__pycache__"]
    for _fn in sorted(_filenames):
        if not _fn.endswith(".py"):
            continue
        _rel = os.path.relpath(os.path.join(_dirpath, _fn), _sent_root)
        _tree = _sent_ast.parse(open(os.path.join(_dirpath, _fn), encoding="utf-8").read())
        for _n in _sent_ast.walk(_tree):
            if not isinstance(_n, _sent_ast.Compare) or len(_n.ops) != 1:
                continue
            if not isinstance(_n.ops[0], _sent_ast.NotIn):
                continue
            _lhs = _n.left
            if not (isinstance(_lhs, _sent_ast.Constant) and isinstance(_lhs.value, str)
                    and _lhs.value.startswith("NOT") and len(_lhs.value) > 3):
                continue
            _sent_seen += 1
            _positive = _lhs.value[3:]          # "NOTINSTALLED" -> "INSTALLED"
            # The positive token must be tested somewhere in the same enclosing expression.
            _ok = False
            for _outer in _sent_ast.walk(_tree):
                if not isinstance(_outer, _sent_ast.BoolOp):
                    continue
                if not any(_c is _n for _c in _sent_ast.walk(_outer)):
                    continue
                for _c in _sent_ast.walk(_outer):
                    if (isinstance(_c, _sent_ast.Compare) and len(_c.ops) == 1
                            and isinstance(_c.ops[0], _sent_ast.In)
                            and isinstance(_c.left, _sent_ast.Constant)
                            and _c.left.value == _positive):
                        _ok = True
            if not _ok:
                _sent_bad.append("%s:%d  %r without a matching %r"
                                 % (_rel, _n.lineno, _lhs.value, _positive))

check("sweep: the negative-sentinel scan found probes to check", _sent_seen >= 3,
      "found %d" % _sent_seen)
check("probes: a negative sentinel is always paired with its positive one",
      not _sent_bad,
      "an EMPTY read passes these, inverting the answer: %s" % "; ".join(_sent_bad))

# ── a suite's REPORTER must not be the thing that fails ──────────────────────────────────────
# Every suite here ends by printing its results. That loop did `"  [%s]" % detail`, which raises
# TypeError when detail is a tuple or an int — and it only ever runs that branch for a FAILING
# check. So a check written with a non-string detail was green forever and, the one time it
# mattered, printed a traceback instead of its own name, took the tally with it, and skipped the
# suite's cleanup(). Seen twice in one day, in two different suites.
#
# Two gates, because either alone can be worked around: the reporter must use the tuple form, and
# no check() call may hand it something that is obviously not a string.
import ast as _rep_ast
# Every suite on disk, globbed: the hand-kept list of seven left out perf_budget_test.py, which CI
# runs and whose printer had exactly the fragile form (review 1011d).
_REPORTER_SUITES = sorted("tests/" + os.path.basename(_p)
                          for _p in glob.glob(os.path.join(_root, "tests", "*_test.py")))
_rep_fragile, _rep_seen = [], 0
for _f in _REPORTER_SUITES:
    _src = open(os.path.join(_root, _f), encoding="utf-8").read()
    _rep_seen += 1
    # the safe forms: "% (detail,)" or an explicit str()/repr() around it — neither is `% detail`
    if re.search(r"\[%s\]\"\s*%\s*detail\b", _src):
        _rep_fragile.append(_f)
check("suites: the result printer was actually read",
      _rep_seen == len(_REPORTER_SUITES) >= 9 and "tests/perf_budget_test.py" in _REPORTER_SUITES,
      "read %d of %r" % (_rep_seen, _REPORTER_SUITES))
check("suites: no result printer raises on a non-string detail",
      not _rep_fragile,
      "a FAILING check in these prints a TypeError instead of its name: %s" % ", ".join(_rep_fragile))

_det_bad = []
# Every part on disk, globbed: a hand-kept list named parts 01-06 and stayed that way while parts
# 07-13 were added, so a tuple detail in any of them went unread by the gate that exists for it.
_det_parts = sorted("tests/unit/" + os.path.basename(_p)
                    for _p in glob.glob(os.path.join(_root, "tests", "unit", "part*.py")))
# The glob found this very file: a wrong path would find nothing and read as a clean pass.
check("suites: the tuple-detail gate's glob finds the part files (this one included)",
      "tests/unit/part06.py" in _det_parts, _det_parts)
# The smoke suite's check() calls are in its parts too, since it was split for CodeQL.
for _f in _REPORTER_SUITES + _det_parts + _SMOKE_SUITE_FILES[1:]:
    _tree = _rep_ast.parse(open(os.path.join(_root, _f), encoding="utf-8").read())
    for _n in _rep_ast.walk(_tree):
        if not (isinstance(_n, _rep_ast.Call) and getattr(_n.func, "id", "") == "check"):
            continue
        if len(_n.args) < 3:
            continue
        _d = _n.args[2]
        # Only a MULTI-ELEMENT TUPLE is a hazard: "%s" % (1, 2) raises, while a list, an int,
        # a dict, None and a 1-tuple all format fine. Flagging len() or sorted() here would be
        # noise — checked directly rather than assumed.
        if isinstance(_d, _rep_ast.Tuple) and len(_d.elts) > 1:
            _det_bad.append("%s:%d passes a %d-tuple" % (_f, _n.lineno, len(_d.elts)))
check("suites: no check() hands its reporter something that is not a string",
      not _det_bad, "; ".join(_det_bad[:6]))

# The suite is now a runner plus tests/unit/part*.py, and the runner names the parts explicitly.
# Drop one from that list — or add a part and forget to — and the suite reports a smaller total
# and still exits 0. The check that every part RAN lives in tests/unit_test.py, after the imports:
# one here, in a part, disappeared along with this part when it was the one dropped.

# ── every _run() command is a literal, or shlex.quote()d ─────────────────────────────────────
# _run() executes with shell=True. Bandit rates that HIGH (B602) and the repo suppresses it,
# correctly: every one of its call sites today passes either a string literal or a value wrapped
# in shlex.quote(). But that is a property held by CONVENTION, and the suppression means nothing
# will complain the day someone writes _run(f"systemctl restart {name}") with `name` off a form.
# The suppression is only honest if something enforces what it assumes.
#
# A part is accepted when it is:
#   * a literal, or an f-string/%-format built only from literals;
#   * shlex.quote(...);
#   * a local name provably bound to a literal in the same function — including a `for x in [...]`
#     over constants. That is what makes `tee = "tee" if root else "sudo tee"` and
#     `log_file = "/var/log/apt/history.log"` pass without a marker, since they are genuinely safe.
# Anything else fails, and the fix is shlex.quote() — not an exemption.
import ast as _sh_ast

# _run_verb_shell is system_ops' capped runner for the pre-helper verb form (it replaced _run at
# that one call site so the output is bounded) — shell=True like _run, so held to the same rule.
_SHELL_RUNNERS = {"_run", "_run_verb_shell"}


def _literal_names(fn):
    """Names bound ONLY to string literals inside `fn` — assignments, and loops over literal lists.
    A name rebound to anything non-literal anywhere in the function is excluded, so a variable that
    is a constant on one branch and a request value on another is never treated as safe."""
    good, bad = set(), set()

    def _is_lit(node):
        if isinstance(node, _sh_ast.Constant):
            return isinstance(node.value, str)
        if isinstance(node, _sh_ast.IfExp):          # "tee" if root else "sudo tee"
            return _is_lit(node.body) and _is_lit(node.orelse)
        if isinstance(node, _sh_ast.JoinedStr):
            return all(not isinstance(v, _sh_ast.FormattedValue) for v in node.values)
        return False

    # Every other way a name gets a value makes it non-literal (review 1012d: a parameter, a `+=`
    # and a `:=` passed as literals): any Name stored outside the bindings below, the function's
    # parameters, an `except … as` name and an import inside the function.
    lit_targets = set()
    for n in _sh_ast.walk(fn):
        if (isinstance(n, (_sh_ast.Assign, _sh_ast.AnnAssign)) and n.value is not None
                and _is_lit(n.value)):
            lit_targets |= {id(t) for t in getattr(n, "targets", [getattr(n, "target", None)])
                            if isinstance(t, _sh_ast.Name)}
        elif (isinstance(n, _sh_ast.For) and isinstance(n.target, _sh_ast.Name)
              and isinstance(n.iter, (_sh_ast.List, _sh_ast.Tuple))
              and all(_is_lit(e) for e in n.iter.elts)):
            lit_targets.add(id(n.target))
    for n in _sh_ast.walk(fn):
        if isinstance(n, _sh_ast.Name) and isinstance(n.ctx, _sh_ast.Store):
            (good if id(n) in lit_targets else bad).add(n.id)
        elif isinstance(n, _sh_ast.arg):
            bad.add(n.arg)
        elif isinstance(n, _sh_ast.ExceptHandler) and n.name:
            bad.add(n.name)
        elif isinstance(n, (_sh_ast.Import, _sh_ast.ImportFrom)):
            bad |= {(a.asname or a.name).split(".")[0] for a in n.names}
        else:
            bad |= _r20d_other_bindings(n)
    return good - bad


def _r20d_other_bindings(n):
    """Names node `n` binds without a Name node.

    A match capture binds a string, and a `global`/`nonlocal` name can be rebound to anything by
    another function (review 1013a).
    """
    if isinstance(n, (_sh_ast.Global, _sh_ast.Nonlocal)):
        return set(n.names)
    _caps = (getattr(n, "name", None) if isinstance(n, (_sh_ast.MatchAs, _sh_ast.MatchStar))
             else getattr(n, "rest", None) if isinstance(n, _sh_ast.MatchMapping) else None)
    return {_caps} if _caps else set()


def _shell_part_ok(node, lits):
    if isinstance(node, _sh_ast.Constant):
        return True
    if isinstance(node, _sh_ast.Name):
        return node.id in lits
    if isinstance(node, _sh_ast.IfExp):
        return _shell_part_ok(node.body, lits) and _shell_part_ok(node.orelse, lits)
    if isinstance(node, _sh_ast.Call):
        f = node.func
        if (isinstance(f, _sh_ast.Attribute) and f.attr == "quote") or \
                (isinstance(f, _sh_ast.Name) and f.id == "quote"):
            return True                                     # shlex.quote(x)
        # remote_command() is the one other accepted builder. It is safe by a different mechanism:
        # check_args() validates every argument against the verb's own full-match validator, and
        # the body is shlex.join() except for the _REMOTE_ACTIONS verbs that build their own
        # string. That is not taken on trust — the injection sweep below drives every verb and
        # argument position with shell metacharacters and fails if one reaches the interpreted
        # part of the command. The two gates interlock: this exemption is only as good as that
        # sweep, and that sweep is what would break first.
        return (isinstance(f, _sh_ast.Attribute) and f.attr == "remote_command")
    if isinstance(node, _sh_ast.JoinedStr):                 # f"..."
        return all(_shell_part_ok(v.value, lits) if isinstance(v, _sh_ast.FormattedValue) else True
                   for v in node.values)
    if isinstance(node, _sh_ast.BinOp):                     # "a" + x, "a %s" % (x,)
        if isinstance(node.op, _sh_ast.Mod):
            rhs = node.right
            elts = rhs.elts if isinstance(rhs, (_sh_ast.Tuple, _sh_ast.List)) else [rhs]
            return _shell_part_ok(node.left, lits) and all(_shell_part_ok(e, lits) for e in elts)
        return _shell_part_ok(node.left, lits) and _shell_part_ok(node.right, lits)
    return False


_shell_bad, _shell_seen = [], 0
for _py in sorted(glob.glob(os.path.join(_root, "panel", "**", "*.py"), recursive=True)
                  + [os.path.join(_root, "panel", "install", "app.py")]):
    try:
        _tree = _sh_ast.parse(open(_py, encoding="utf-8").read())
    except SyntaxError:
        continue
    for _fn in _sh_ast.walk(_tree):
        if not isinstance(_fn, (_sh_ast.FunctionDef, _sh_ast.AsyncFunctionDef)):
            continue
        _lits = _literal_names(_fn)
        for _c in _sh_ast.walk(_fn):
            # By name OR attribute (`so._run(...)`): a call spelled through a module alias was
            # skipped, not judged (review 1011e).
            if (isinstance(_c, _sh_ast.Call)
                    and getattr(_c.func, "id", getattr(_c.func, "attr", None)) in _SHELL_RUNNERS
                    and _c.args):
                _shell_seen += 1
                if not _shell_part_ok(_c.args[0], _lits):
                    _shell_bad.append("%s:%d in %s()" % (os.path.basename(_py), _c.lineno, _fn.name))
# The positive control for the gate below: an AST walk that matches nothing passes it vacuously.
# The floor tracks the real count and moves with it — it went 30 -> 29 when
# enable_unattended_upgrades stopped hand-rolling `printf … | sudo tee` and went through the write
# verb like every other root-owned write in that module, and 29 -> 27 when the debug report's uname
# and journalctl reads moved from shell _run() to the argv runner _debug_run(), and 27 -> 25 when
# the Tailscale SSH toggle's two `tailscale set --ssh` went through the helper's verb.
check("shell: the _run() scan actually found the call sites", _shell_seen >= 25,
      "only %d matched — the scan stopped finding them, so the gate below proves nothing"
      % _shell_seen)
check("shell: every _run() command is a literal or shlex.quote()d", not _shell_bad,
      "unquoted interpolation into a shell=True command at: " + "; ".join(_shell_bad[:5]))


def _r19d_shell_ctl(src):
    """Is the first _run() in `src`'s first function judged safe by the gate above?"""
    _f = next(_n for _n in _sh_ast.walk(_sh_ast.parse(src)) if isinstance(_n, _sh_ast.FunctionDef))
    _call = next(_c for _c in _sh_ast.walk(_f) if isinstance(_c, _sh_ast.Call)
                 and getattr(_c.func, "id", None) == "_run")
    return _shell_part_ok(_call.args[0], _literal_names(_f))


# A name bound to a literal on one path and to anything else on another is not a literal: as a
# parameter, through `+=`, `:=`, `with … as`, `except … as`, a comprehension or an unpacking
# (review 1012d: the first three passed). The literal-only shapes still pass (control).
_r19d_shell_refused = {_k: _r19d_shell_ctl(_v) for _k, _v in {
    "plain": "def f(name):\n    _run('systemctl restart ' + name)\n",
    "augassign": "def f(name):\n    cmd = 'systemctl restart '\n    cmd += name\n    _run(cmd)\n",
    "parameter": "def f(name=''):\n    if not name:\n        name = 'ssh'\n    _run('systemctl restart ' + name)\n",
    "walrus": "def f(x):\n    c = 'a'\n    if (c := x):\n        _run(c)\n",
    "with-as": "def f():\n    c = 'a'\n    with open('p') as c:\n        _run(c)\n",
    "except-as": "def f():\n    c = 'a'\n    try:\n        pass\n    except OSError as c:\n        _run(c)\n",
    "unpacking": "def f(x):\n    c = 'a'\n    c, d = x\n    _run(c)\n",
    "comprehension": "def f(xs):\n    c = 'a'\n    [_run(c) for c in xs]\n",
    "import": "def f():\n    c = 'a'\n    from os import sep as c\n    _run(c)\n",
    # review 1013a: a match capture, and a global another function can rebind.
    "match capture": "def f(x):\n    c = 'a'\n    match x:\n        case [c]:\n            _run(c)\n",
    "match star": "def f(x):\n    c = 'a'\n    match x:\n        case [*c]:\n            _run(c)\n",
    "match rest": "def f(x):\n    c = 'a'\n    match x:\n        case {**c}:\n            _run(c)\n",
    "global": "def f():\n    global c\n    c = 'a'\n    _run(c)\n"}.items()}
_r19d_shell_kept = {_k: _r19d_shell_ctl(_v) for _k, _v in {
    "literal": "def f():\n    c = 'systemctl restart ssh'\n    _run(c)\n",
    "annotated literal": "def f():\n    c: str = 'a'\n    _run(c)\n",
    "loop over literals": "def f():\n    for c in ('a', 'b'):\n        _run(c)\n"}.items()}
check("shell: ...a name rebound by a parameter, +=, :=, with/except as, unpacking, a comprehension, "
      "an import, a match capture or a global is not a literal, and literal-only names still are (control)",
      not any(_r19d_shell_refused.values()) and all(_r19d_shell_kept.values()),
      repr((_r19d_shell_refused, _r19d_shell_kept)))

# ── no remote verb can put a shell metacharacter where the shell will read it ─────────────────
# remote_command() renders a verb as a shell string that runs AS ROOT on a remote host. Most of it
# is shlex.join(), which quotes everything. But _REMOTE_ACTIONS verbs build their own string, and
# four of them interpolate their arguments UNQUOTED — f2b-set-sshd-ports into a sed program,
# sshd-set-directive into another, content-scan into a for-list, content-dir-create into install
# -o/-g.
#
# Those are safe today, and only because their validators are strict full-matches over charsets
# with no metacharacters in them. Nothing tested that. Loosening one — letting a directive value
# take a space, adding '+' to a port list — would open command injection as root over SSH, and
# every existing test would still pass.
#
# So this asserts the property the quoting-free style depends on, for EVERY verb in the table
# including ones added later: feed each argument position a payload of shell metacharacters, and
# either the validator rejects it, or it must not survive anywhere the shell would act on it.
# Two prefixes, and the digit one is not padding: a validator that demands a leading digit (a port
# list) rejects every "x..." payload before the metacharacter is ever considered, so the sweep
# passed over a real injection and only an unrelated older test caught it. A payload has to be
# plausible enough to reach the charset being tested.
_INJ_SEEDS = [";id", "$(id)", "`id`", "|id", "&&id", "\nid", ">out", "<in", "'y", '"y', " id",
              "*", "$IFS", "\\", "#c"]
# Single characters as well as seeded ones. A charset can be narrow enough to reject every payload
# with letters in it and still admit the one character that matters — a lone "'" ends the quoting
# around a sed program, and "1'y" was refused for the "y" while "1'" would have gone through. The
# quote characters belong here for exactly that reason.
_INJ_BARE = ";|&$`<>* '\"\\\n"
_INJ_PAYLOADS = ([("x" + _s) for _s in _INJ_SEEDS] + [("1" + _s) for _s in _INJ_SEEDS]
                 + [("1" + _c) for _c in _INJ_BARE] + [("x" + _c) for _c in _INJ_BARE])
_INJ_META = set(";|&$`\n<>*\\\"' #")


def _outside_single_quotes(cmd):
    """What the SHELL still interprets: the command with '...' literals removed.

    This is the right model rather than a substring search — shlex.quote() wraps its argument in
    single quotes, and inside those the shell interprets nothing at all. So a payload that shows up
    only inside a quoted run is harmless, and one that shows up outside is not."""
    out, i, n = [], 0, len(cmd)
    while i < n:
        if cmd[i] == "'":
            j = cmd.find("'", i + 1)
            if j < 0:
                out.append(cmd[i:])
                break
            i = j + 1
        else:
            out.append(cmd[i])
            i += 1
    return "".join(out)


# Candidate values to fill the positions NOT under test. Anything a validator accepts will do —
# the point is only to get past check_args so the position being probed is actually reached.
_INJ_FILLERS = ["abc", "1", "22", "root", "yes", "no", "prohibit-password", "-", "gmod",
                "gmodserver", "PermitRootLogin", "PasswordAuthentication", "1720000000", "2",
                "ssh-ed25519 AAAA", "0", "10", "2026-01-02", "2026-01-02 03:04:05", "hour",
                "mariadb", "socket", "tcp3306", "gs1_a", "native", "game", "100.70.1.2", "ro", "keep"]
_inj_bad, _inj_checked, _inj_nofill, _inj_base_exposed = [], 0, [], {}
for _verb in sorted(_priv._REMOTE_ACTIONS):
    _spec = _priv._ARGV.get(_verb)
    if not _spec:
        continue
    _vals = _spec[0]
    _rest = _vals[-1] if _vals and isinstance(_vals[-1], _priv.Rest) else None
    _arity = (len(_vals) - 1 + max(1, _rest.minimum)) if _rest else len(_vals)
    # A VALID filler per position, derived from the position's own validator. A single generic
    # filler made this sweep vacuous for every multi-argument verb: "abc" fails _sshd_key at arg0,
    # so check_args rejected before arg1 was ever reached and the payload was never tested there.
    _fill = []
    for _v in (list(_vals[:-1]) + [_rest.check] * max(1, _rest.minimum)) if _rest else list(_vals):
        _got = None
        for _cand in _INJ_FILLERS:
            try:
                _v(_cand)
                _got = _cand
                break
            except Exception:
                continue
        _fill.append(_got)
    if any(f is None for f in _fill):
        _inj_nofill.append(_verb)
        continue
    # Per-position fillers are not always a valid VECTOR: sshd-set-directive additionally requires
    # the value to be one its key allows, so "PermitRootLogin abc" passes both validators and is
    # still refused. Re-pick positions until check_args accepts the whole thing.
    try:
        _priv.check_args(_verb, _fill)
    except Exception:
        for _i in range(len(_fill)):
            for _cand in _INJ_FILLERS:
                _try = list(_fill)
                _try[_i] = _cand
                try:
                    _priv.check_args(_verb, _try)
                    _fill = _try
                    break
                except Exception:
                    continue
            try:
                _priv.check_args(_verb, _fill)
                break
            except Exception:
                continue
    try:
        _priv.check_args(_verb, _fill)
        _inj_base_exposed[_verb] = _outside_single_quotes(_priv.remote_command(_verb, _fill))
    except Exception:
        _inj_nofill.append(_verb)
        continue
    for _pos in range(_arity):
        # ...and the position's own filler with each seed and bare character after it: a validator
        # that demands another prefix (`gs…` for a database name, `tcp…`, a date, `https://`) refused
        # every "x…"/"1…" payload on its shape, so its charset was never probed (review 1118 T4).
        _own = [_fill[_pos] + _s for _s in _INJ_SEEDS] + [_fill[_pos] + _c for _c in _INJ_BARE]
        for _pay in _INJ_PAYLOADS + _own:
            _args = list(_fill)
            _args[_pos] = _pay
            _inj_checked += 1
            try:
                _priv.check_args(_verb, _args)
            except Exception:
                continue          # rejected by the validator — the intended outcome
            try:
                _cmd = _priv.remote_command(_verb, _args)
            except Exception:
                continue
            # Compare against the SAME command built from benign arguments and report any
            # metacharacter the payload ADDED to the interpreted part. Asking whether the whole
            # payload survived verbatim was too weak: a validator that accepts ";" but strips the
            # letters after it still yields a command separator, and that check saw nothing
            # because "1;id" was not present as a string.
            _exposed = _outside_single_quotes(_cmd)
            _added = [c for c in sorted(_INJ_META)
                      if _exposed.count(c) > _inj_base_exposed[_verb].count(c)]
            if _added:
                _inj_bad.append("%s arg%d %r adds %r" % (_verb, _pos, _pay, "".join(_added)))
check("privileged: every remote verb got a valid filler, so every position was reached",
      not _inj_nofill,
      "no filler found for: %s — those verbs' later arguments were never probed"
      % ", ".join(_inj_nofill))
check("privileged: the injection sweep actually ran", _inj_checked >= 200,
      "only %d combinations tried — the sweep stopped covering the table" % _inj_checked)
check("privileged: no remote verb lets a metacharacter reach the shell",
      not _inj_bad,
      "accepted AND left unquoted: " + "; ".join(_inj_bad[:6]))

# ── The value that keys the login throttle must not be chosen by the client ───────────────────
# client_ip() keys the login throttle, the API-token throttle, the audit log, data/auth.log (which
# the panel-login fail2ban jail parses) and the 7-day auto-block counts. WHOM to trust and WHAT to
# read are different questions and only the first was being asked: the answer to the second was
# X-Forwarded-For's FIRST hop, the one element of that header a client always controls, because a
# proxy can only append to its right.
#
# Measured through the real /login with the README's own deployment: twenty failed logins from one
# client, each with a different X-Forwarded-For, were never rate-limited and left twenty separate
# throttle keys. With a constant value the same loop blocked at attempt 8.
from panel.security import auth as _ip_auth                                       # noqa: E402
from flask import Flask as _IpFlask                                               # noqa: E402
_ip_app = _IpFlask(__name__)


# A local account that is not a proxy (a game-server user with a shell), and one that is (nginx's).
_IP_GAME_UID, _IP_PROXY_UID = 54321, 33
_IP_UNREADABLE = object()          # peer_uid: /proc/net could not name the socket's owner


def _ip_for(headers, remote="127.0.0.1", trust_proxy=False, proxy_fix_orig=None, root_peer=True,
            trusted=None, proxy_users=(_IP_PROXY_UID,), peer_uid=None):
    # root_peer: the loopback caller is tailscaled (a root-owned socket), the Serve shape these
    # checks are about. A non-root loopback caller is not trusted at all — see part02.
    # trusted / proxy_users: config.json's trusted_proxies / trusted_proxy_users (None = default).
    # peer_uid: who owns the loopback peer's socket, when it is not root_peer's 0-or-a-game-user.
    _ip_app.config["_TRUST_PROXY"] = trust_proxy
    getattr(_ip_auth, "configure_proxy_trust", lambda _a, _c: None)(
        _ip_app, {"trust_proxy": trust_proxy, "trusted_proxies": trusted,
                  "trusted_proxy_users": list(proxy_users) if proxy_users is not None else None})
    env = {"REMOTE_ADDR": remote}
    if proxy_fix_orig is not None:
        env["werkzeug.proxy_fix.orig"] = {"REMOTE_ADDR": proxy_fix_orig}
    _uid = peer_uid if peer_uid is not None else (0 if root_peer else _IP_GAME_UID)
    _saved_lpt, _saved_uid = _ip_auth._loopback_proxy_trusted, _ip_auth._loopback_peer_uid
    _ip_auth._loopback_proxy_trusted = lambda: root_peer
    _ip_auth._loopback_peer_uid = lambda _env: None if _uid is _IP_UNREADABLE else _uid
    try:
        with _ip_app.test_request_context("/", headers=headers, environ_overrides=env):
            return _ip_auth.client_ip()
    finally:
        _ip_auth._loopback_proxy_trusted, _ip_auth._loopback_peer_uid = _saved_lpt, _saved_uid


# X-Forwarded-For's LAST hop wins, and X-Real-IP is only the fallback. The order used to be the
# other way round, on the premise that a proxy setting X-Real-IP has overwritten whatever the
# client sent. True of nginx and Caddy; NOT true of Tailscale Serve, which this panel enables by
# itself and which proxies to loopback — so `behind_proxy` is True with no configuration, and
# Serve's addProxyForwardedHeaders sets only the X-Forwarded-* trio and passes a client-supplied
# X-Real-IP straight through. That made the login throttle key client-chosen on the DEFAULT
# deployment: a fresh bucket per request, so LOGIN_MAX_FAILS was never reached.
eq("client_ip: the LAST X-Forwarded-For hop wins over a client-supplied X-Real-IP",
   _ip_for({"X-Real-IP": "9.9.9.9", "X-Forwarded-For": "100.64.0.5"}), "100.64.0.5")
eq("client_ip: X-Forwarded-For takes the LAST hop, not the first",
   _ip_for({"X-Forwarded-For": "9.9.9.9, 198.51.100.4, 100.64.0.5"}), "100.64.0.5")
eq("client_ip: X-Real-IP is still read when there is no X-Forwarded-For at all",
   _ip_for({"X-Real-IP": "100.64.0.5"}), "100.64.0.5")
# A key space is only bounded while the values are addresses — anything else is a client picking
# its own throttle bucket, so it falls through to the socket peer.
eq("client_ip: a non-address X-Forwarded-For hop is not a bucket key",
   _ip_for({"X-Forwarded-For": "not-an-ip"}), "127.0.0.1")
eq("client_ip: a non-address X-Real-IP is not a bucket key",
   _ip_for({"X-Real-IP": "../../etc/passwd"}), "127.0.0.1")
eq("client_ip: a bracketed IPv6 hop with a port is still read",
   _ip_for({"X-Forwarded-For": "[2001:db8::5]:443"}), "2001:db8::5")
eq("client_ip: a direct connection ignores both headers",
   _ip_for({"X-Real-IP": "100.64.0.5", "X-Forwarded-For": "9.9.9.9"}, remote="203.0.113.9"),
   "203.0.113.9")
# With trust_proxy, ProxyFix has already rewritten remote_addr FROM the header being judged — so
# the original socket peer is what decides, and the last X-Forwarded-For hop is what is read.
eq("client_ip: behind a declared proxy, the header the proxy sets wins over the rewritten peer",
   _ip_for({"X-Real-IP": "9.9.9.9", "X-Forwarded-For": "100.64.0.5"},
           remote="9.9.9.9", trust_proxy=True, proxy_fix_orig="127.0.0.1"), "100.64.0.5")
# ...and the FALLTHROUGH is held to the same rule. A proxy that passes the client's header through
# unappended leaves ProxyFix copying "bogus-<n>" into remote_addr unparsed; both branches above
# refused it, and `return remote` handed it straight back as the key — a fresh bucket per attempt.
eq("client_ip: behind ProxyFix, a non-address hop does not come back via remote_addr",
   _ip_for({"X-Forwarded-For": "bogus-7"}, remote="bogus-7", trust_proxy=True,
           proxy_fix_orig="10.0.0.5"), "10.0.0.5")
eq("client_ip: (control) ...while a real address in that same position is still the client",
   _ip_for({"X-Forwarded-For": "198.51.100.7"}, remote="198.51.100.7", trust_proxy=True,
           proxy_fix_orig="10.0.0.5", trusted=["10.0.0.0/8"]), "198.51.100.7")
eq("client_ip: a NON-root loopback caller's headers are ignored (a local account, not Serve)",
   _ip_for({"X-Real-IP": "9.9.9.9", "X-Forwarded-For": "100.64.0.5"}, root_peer=False),
   "127.0.0.1")
# Aikido 745379296. trust_proxy used to mean "believe these headers from ANY peer": a panel also
# reachable directly (the auto bind picks 0.0.0.0 when Serve is not proxying) believed whoever
# connected, and on the README's own layout (proxy + bind 127.0.0.1) so did every local account —
# a popped game account included, the attacker _loopback_proxy_trusted exists to stop. Either way
# a fresh X-Forwarded-For per attempt was a fresh throttle bucket, and failures were written to
# auth.log under an address the attacker chose for fail2ban and the auto-block to ban. Now: only
# from a peer in trusted_proxies (default loopback), and from loopback only when the socket is
# root's, the panel's own account's, or a proxy account's (trusted_proxy_users).
eq("client_ip: a declared proxy on loopback is believed when a proxy account owns the socket",
   _ip_for({"X-Forwarded-For": "100.64.0.5"}, trust_proxy=True, root_peer=False,
           peer_uid=_IP_PROXY_UID), "100.64.0.5")
eq("client_ip: ...but not when a local account that is no proxy dialled loopback (745379296)",
   _ip_for({"X-Forwarded-For": "100.64.0.5"}, trust_proxy=True, root_peer=False), "127.0.0.1")
eq("client_ip: ...and ProxyFix's rewritten remote_addr does not bring the header back",
   _ip_for({"X-Forwarded-For": "100.64.0.5"}, remote="100.64.0.5", trust_proxy=True,
           proxy_fix_orig="127.0.0.1", root_peer=False), "127.0.0.1")
eq("client_ip: under trust_proxy a DIRECT peer's X-Forwarded-For is not believed (745379296)",
   _ip_for({"X-Forwarded-For": "192.0.2.77"}, remote="192.0.2.77", trust_proxy=True,
           proxy_fix_orig="203.0.113.9"), "203.0.113.9")
eq("client_ip: ...nor its X-Real-IP",
   _ip_for({"X-Real-IP": "192.0.2.77"}, remote="203.0.113.9", trust_proxy=True,
           proxy_fix_orig="203.0.113.9"), "203.0.113.9")
eq("client_ip: a proxy on another machine is believed once it is in trusted_proxies (control)",
   _ip_for({"X-Forwarded-For": "192.0.2.77"}, remote="192.0.2.77", trust_proxy=True,
           proxy_fix_orig="203.0.113.9", trusted=["203.0.113.0/24"]), "192.0.2.77")
eq("client_ip: trusted_proxies REPLACES the default, so a listed remote proxy does not also admit "
   "every local account",
   _ip_for({"X-Forwarded-For": "192.0.2.77"}, remote="192.0.2.77", trust_proxy=True,
           proxy_fix_orig="127.0.0.1", trusted=["203.0.113.0/24"]), "127.0.0.1")
eq("client_ip: a dual-stack bind's ::ffff:127.0.0.1 is loopback to trusted_proxies too",
   _ip_for({"X-Forwarded-For": "192.0.2.77"}, remote="192.0.2.77", trust_proxy=True,
           proxy_fix_orig="::ffff:127.0.0.1"), "192.0.2.77")
eq("client_ip: root and the panel's own account are always believed on loopback, whatever "
   "trusted_proxy_users lists",
   (_ip_for({"X-Forwarded-For": "192.0.2.7"}, trust_proxy=True, proxy_users=[], peer_uid=0),
    _ip_for({"X-Forwarded-For": "192.0.2.8"}, trust_proxy=True, proxy_users=[],
            peer_uid=os.getuid())), ("192.0.2.7", "192.0.2.8"))
eq("client_ip: an unreadable socket owner on loopback is not believed",
   _ip_for({"X-Forwarded-For": "192.0.2.9"}, trust_proxy=True, root_peer=False,
           peer_uid=_IP_UNREADABLE), "127.0.0.1")
# The fallback on its own: the untrusted branch returns the SOCKET peer. The first version of this
# fix returned remote_addr there, which ProxyFix had already rewritten from the refused header, so
# every refusal above would still have keyed the spoofed address.
_ip_saved_rctp = getattr(_ip_auth, "_request_came_through_proxy", None)
try:
    _ip_auth._request_came_through_proxy = lambda _peer: False
    eq("client_ip: a refused peer is keyed by the socket peer, never by ProxyFix's remote_addr",
       _ip_for({"X-Forwarded-For": "192.0.2.77"}, remote="192.0.2.77", trust_proxy=True,
               proxy_fix_orig="203.0.113.9"), "203.0.113.9")
finally:
    _ip_auth._request_came_through_proxy = _ip_saved_rctp
# What the refusal costs a real proxy that is not listed: every client keyed as the proxy, one
# shared throttle bucket. So it is said in the log — once per peer, not once per request — naming
# the setting that fixes it.
from logging import Handler as _IpHandler, WARNING as _IP_WARNING, getLogger as _ip_logger  # noqa: E402


class _IpWarned(_IpHandler):
    def __init__(self):
        _IpHandler.__init__(self)
        self.got = []

    def emit(self, rec):
        if rec.levelno >= _IP_WARNING:
            self.got.append(rec.getMessage())


_ip_h = _IpWarned()
_ip_logger("panel.app").addHandler(_ip_h)
getattr(_ip_auth, "_ignored_proxy_warned", {}).clear()      # the checks above warned already
try:
    for _ in range(5):
        _ip_for({"X-Forwarded-For": "192.0.2.77"}, remote="192.0.2.77", trust_proxy=True,
                proxy_fix_orig="198.51.100.200")
    _ip_for({"X-Forwarded-For": "192.0.2.77"}, trust_proxy=True, root_peer=False)
    _ip_for({}, remote="198.51.100.201", trust_proxy=True)        # no header: nothing to ignore
    # A socket peer carrying an IPv6 zone: ipaddress accepts any text after '%', and the warning
    # is a log line. (A real peer's zone is an interface name; the text here is the worst case.)
    _ip_for({"X-Forwarded-For": "192.0.2.77"}, remote="192.0.2.77", trust_proxy=True,
            proxy_fix_orig="fe80::77%x FORGED ban for 203.0.113.9")
finally:
    _ip_logger("panel.app").removeHandler(_ip_h)
_ip_w_remote = [m for m in _ip_h.got if "198.51.100.200" in m]
check("client_ip: an ignored X-Forwarded-For is logged once per peer, naming trusted_proxies",
      len(_ip_w_remote) == 1 and "trusted_proxies" in _ip_w_remote[0], repr(_ip_h.got))
check("client_ip: ...and for a local account, naming the uid and trusted_proxy_users",
      any("127.0.0.1" in m and str(_IP_GAME_UID) in m and "trusted_proxy_users" in m
          for m in _ip_h.got), repr(_ip_h.got))
check("client_ip: ...and a peer that sent no forwarding header is not warned about",
      not any("198.51.100.201" in m for m in _ip_h.got), repr(_ip_h.got))
check("client_ip: the ignored-proxy warning names a zoned peer by its address alone",
      any("fe80::77" in m for m in _ip_h.got) and not any("FORGED" in m for m in _ip_h.got),
      repr(_ip_h.got))
# config.json's values, parsed once: a bad entry is skipped (and said), a bare string is one entry.
_ip_cfg_app = _IpFlask("ip_cfg")
_ip_conf = getattr(_ip_auth, "configure_proxy_trust", None)
_ip_cfg_h = _IpWarned()
_ip_logger("panel.app").addHandler(_ip_cfg_h)
try:
    if _ip_conf is not None:
        _ip_conf(_ip_cfg_app, {"trust_proxy": True,
                               "trusted_proxies": ["10.0.0.5", "not-an-ip", "fd00::/8"],
                               "trusted_proxy_users": ["root", "no-such-user-here", 4242]})
finally:
    _ip_logger("panel.app").removeHandler(_ip_cfg_h)
# Named by position, never echoed: whatever was typed into config.json is not a log line's to carry.
check("config: a bad trusted_proxies / trusted_proxy_users entry is named by its place, not echoed",
      any("trusted_proxies: entry 2 " in m for m in _ip_cfg_h.got)
      and any("trusted_proxy_users: entry 2 " in m for m in _ip_cfg_h.got)
      and not any("not-an-ip" in m or "no-such-user-here" in m for m in _ip_cfg_h.got),
      repr(_ip_cfg_h.got))
check("config: trusted_proxies keeps the entries that parse, as networks",
      [str(n) for n in _ip_cfg_app.config.get("_TRUSTED_PROXIES", ())] == ["10.0.0.5/32", "fd00::/8"],
      repr(_ip_cfg_app.config.get("_TRUSTED_PROXIES")))
check("config: trusted_proxy_users takes names and uids, and always root and the panel's own",
      {0, 4242, os.getuid()} <= set(_ip_cfg_app.config.get("_TRUSTED_PROXY_UIDS", ())),
      repr(_ip_cfg_app.config.get("_TRUSTED_PROXY_UIDS")))
if _ip_conf is not None:
    _ip_conf(_ip_cfg_app, {"trust_proxy": True, "trusted_proxies": "192.0.2.1"})
check("config: a single trusted_proxies string is one entry, not its characters",
      [str(n) for n in _ip_cfg_app.config.get("_TRUSTED_PROXIES", ())] == ["192.0.2.1/32"],
      repr(_ip_cfg_app.config.get("_TRUSTED_PROXIES")))
eq("client_ip: no headers at all -> the socket address",
   _ip_for({}, remote="203.0.113.9"), "203.0.113.9")
# ...and the deployment guide has to set the header it tells the panel to read.
_ip_readme = open(os.path.join(_root, "docs", "configuration.md"), encoding="utf-8").read()
check("docs/configuration.md: the nginx block sets X-Forwarded-For rather than passing the client's through",
      "proxy_add_x_forwarded_for" in _ip_readme,
      "nginx forwards whatever the client sent")

# ── Secure cookies ask whether the panel is REACHED over HTTPS ────────────────────────────────
# The flag mirrored _effective_https's Tailscale case and not its PROXY case, so the deployment
# the README recommends issued the session cookie and the 3-day remember token with no Secure
# flag. And site_domain — a hostname typed into the setup wizard — counted as evidence of TLS,
# which marked the cookies Secure on a panel serving plain HTTP: the browser drops them, the
# password is right, and / bounces to /login forever.
import app as _ck_app                                                              # noqa: E402
import inspect as _ck_inspect                                                       # noqa: E402
_ck_expr = _ck_inspect.getsource(_ck_app._https_ready)
for _label, _cfg, _want in (
        ("fresh install, self-signed TLS", {"use_https": True}, True),
        ("Tailscale Serve in front", {"use_https": True, "tailscale_setup_done": True}, True),
        ("reverse proxy in front", {"use_https": False, "trust_proxy": True}, True),
        ("reverse proxy + a site_domain", {"use_https": False, "trust_proxy": True,
                                           "site_domain": "p.example"}, True),
        ("no TLS anywhere, domain typed in setup", {"use_https": False,
                                                    "site_domain": "p.example"}, False)):
    _got = _ck_app._https_ready(_cfg)
    check("cookies: Secure is %s for %s" % (_want, _label), _got is _want, "got %s" % _got)
check("cookies: the Secure predicate reads trust_proxy", "trust_proxy" in _ck_expr, _ck_expr)
# ── Tailscale Serve stands the panel's own TLS down ONLY on a loopback bind ──────────────────
# It stood down whenever Serve had been set up. The wizard stores bind_host 0.0.0.0 by default and
# nothing that marks Serve done changes it, so the next restart served cleartext HTTP on the public
# interface — passwords and Bearer tokens in the clear. Serve must follow whichever scheme is used.
# An UNSET bind is judged by what boot resolves it to, not by the empty string: with Serve proxying,
# boot binds 127.0.0.1, and treating "" as public switched those installs (the live one among them)
# to self-signed HTTPS for no gain, with Serve reachable only if a re-point succeeded at every boot.
_ts_sbb = _ck_app.ts.suggest_best_bind
try:
    for _label, _bind, _resolves, _want_tls in (
            ("0.0.0.0 (public + tailnet)", "0.0.0.0", None, True),
            ("an unset bind that resolves public (Serve down)", "", "0.0.0.0", True),
            ("an unset bind that resolves loopback (Serve up)", "", "127.0.0.1", False),
            ("a public address", "203.0.113.5", None, True),
            ("127.0.0.1", "127.0.0.1", None, False),
            ("::1", "::1", None, False)):
        _ck_app._RESOLVED_BIND.clear()
        _ck_app.ts.suggest_best_bind = (lambda _r: lambda _p=5000: {"bind_host": _r})(_resolves)
        _ts_cfg = {"use_https": True, "tailscale_setup_done": True, "bind_host": _bind}
        check("https: with Serve set up and bind %s, own TLS is %s" % (_label, _want_tls),
              _ck_app._effective_https(_ts_cfg) is _want_tls, repr(_ck_app._effective_https(_ts_cfg)))
        check("https: ...and Serve is pointed at the scheme actually served (%s)" % _label,
              _ck_app._ts_backend_scheme(_ts_cfg) == ("https+insecure" if _want_tls else "http"),
              _ck_app._ts_backend_scheme(_ts_cfg))
finally:
    _ck_app.ts.suggest_best_bind = _ts_sbb
    _ck_app._RESOLVED_BIND.clear()
# ...and boot binds the same address the TLS decision was made for (one resolver, not two).
with open(_ck_app.__file__, encoding="utf-8") as _ts_fh:
    _ts_main = _ts_fh.read()
_ts_boot = _ts_main[_ts_main.index('if __name__ == "__main__":'):]
check("https: boot's bind comes from _resolved_bind, the same answer the TLS decision reads",
      "host = _resolved_bind(cfg)" in _ts_boot and "suggest_best_bind" not in _ts_boot,
      "boot resolves its bind separately — the scheme Serve is pointed at can disagree with it")
check("cookies: ...and not site_domain, which is not evidence of TLS",
      "site_domain" not in _ck_expr, _ck_expr)

# ── the mount prefix is a PATH, and it is matched as one ──────────────────────────────────────
# _may_trust_header decides WHO may set X-Forwarded-Prefix; nothing constrained WHAT it could say,
# so a trusted-source request could set SCRIPT_NAME to "//evil.example" and have every url_for()
# on the page it got back, and the Location of every redirect, point off-site — the exact harm the
# docstring says the source rule prevents. And the incoming PATH_INFO strip was a bare substring
# test, so on mount /panel every page was served a second time outside the mount: /panelserver/1
# arrived as SCRIPT_NAME=/panel PATH_INFO=server/1 and answered 200.
from panel.core.middleware import PrefixMiddleware as _PM                          # noqa: E402
for _raw, _want in (("/lgsm", "/lgsm"), ("/ok/", "/ok"), ("", ""),
                    ("//evil.example", ""), ("https://evil.example", ""),
                    ("/a/../../b", ""), ("/x\ny", ""), ("/a b", "")):
    eq("prefix: %r -> %r" % (_raw, _want), _PM._clean_prefix(_raw), _want)

_pm_seen = []


def _pm_app(environ, start_response):
    _pm_seen.append((environ.get("SCRIPT_NAME"), environ.get("PATH_INFO")))
    start_response("200 OK", [])
    return [b""]


_pm = _PM(_pm_app, "/panel")
_o_lc = _PM.__module__ and __import__("panel.core.middleware", fromlist=["load_config"])
_pm_o_cfg = _o_lc.load_config
_o_lc.load_config = lambda: {"tailscale_mount": "/panel"}
try:
    for _path, _want in (("/panel/login", ("/panel", "/login")),
                         ("/panel", ("/panel", "/")),
                         ("/panelserver/1", ("/panel", "/panelserver/1")),
                         ("/paneling", ("/panel", "/paneling"))):
        _pm_seen.clear()
        _pm({"PATH_INFO": _path, "REMOTE_ADDR": "203.0.113.9", "SCRIPT_NAME": ""},
            lambda *a, **k: None)
        eq("prefix: %r is routed as %r" % (_path, _want[1]), _pm_seen[-1], _want)
    # ...and a hostile header, all the way through __call__ — not just through _clean_prefix,
    # which a test can call while the middleware has stopped calling it. With trust_proxy ON:
    # _may_trust_header reads only that, so without it the header was never read and SCRIPT_NAME
    # was "/panel" with _clean_prefix deleted. Trusted, only _clean_prefix can refuse it.
    _o_lc.load_config = lambda: {"tailscale_mount": "/panel", "trust_proxy": True}
    for _hostile in ("//evil.example", "https://evil.example"):
        _pm_seen.clear()
        _pm({"PATH_INFO": "/login", "REMOTE_ADDR": "127.0.0.1", "SCRIPT_NAME": "",
             "HTTP_X_FORWARDED_PREFIX": _hostile}, lambda *a, **k: None)
        check("prefix: X-Forwarded-Prefix %r never becomes SCRIPT_NAME" % _hostile,
              _pm_seen and _pm_seen[-1][0] == "/panel", str(_pm_seen[-1:]))
finally:
    _o_lc.load_config = _pm_o_cfg

# ...and not by the back door. With trust_proxy on, app.py wraps the app in werkzeug's
# ProxyFix(x_prefix=1), which runs FIRST and copies X-Forwarded-Prefix into SCRIPT_NAME with no
# validation. The checks above use a constructor prefix, so the middleware always had a non-empty
# mount to write over it; on the default mount "/" it wrote nothing and ProxyFix's raw value won.
from werkzeug.middleware.proxy_fix import ProxyFix as _pm_PF                       # noqa: E402
_pm_root = _pm_PF(_PM(_pm_app), x_for=1, x_proto=1, x_host=1, x_prefix=1)
_o_lc.load_config = lambda: {"tailscale_mount": "/", "trust_proxy": True}
try:
    for _hdr, _want in (("/lgsm", "/lgsm"),                  # control: a real mount still applies
                        ("//evil.example", ""), ("https://evil.example", "")):
        _pm_seen.clear()
        _pm_root({"PATH_INFO": "/login", "REMOTE_ADDR": "127.0.0.1", "SCRIPT_NAME": "",
                  "REQUEST_METHOD": "GET", "wsgi.url_scheme": "http",
                  "HTTP_X_FORWARDED_PREFIX": _hdr}, lambda *a, **k: None)
        eq("prefix: behind ProxyFix on mount '/', X-Forwarded-Prefix %r gives SCRIPT_NAME %r"
           % (_hdr, _want), _pm_seen[-1][0] if _pm_seen else None, _want)
finally:
    _o_lc.load_config = _pm_o_cfg

# ── the setup wizard's default key path is a path paramiko can open ───────────────────────────
# The form pre-fills "~/.ssh/id_rsa" and paramiko opens key_filename as given, so the literal tilde
# was a file that never exists: key auth with the offered default always failed, blamed on the host.
import ast as _wc_ast                                                              # noqa: E402
from panel.routes import route_helpers as _wc_rh                                   # noqa: E402
eq("setup: the wizard's default key path is expanded",
   _wc_rh.wizard_credential("key", " ~/.ssh/id_rsa "),
   os.path.join(os.path.expanduser("~"), ".ssh", "id_rsa"))
eq("setup: (control) an absolute key path is kept as typed",
   _wc_rh.wizard_credential("key", "/srv/keys/id_ed25519"), "/srv/keys/id_ed25519")
eq("setup: a PASSWORD that starts with ~ is not treated as a path",
   _wc_rh.wizard_credential("password", "~hunter2"), "~hunter2")
_wc_tree = _wc_ast.parse(open(_wc_rh.__file__, encoding="utf-8").read())
_wc_fn = next(n for n in _wc_ast.walk(_wc_tree)
              if isinstance(n, _wc_ast.FunctionDef) and n.name == "setup_wizard")
# The wizard's steps are module functions the view calls (setup_wizard -> _setup_post ->
# _setup_welcome, ...), so "the wizard" is the view plus every module function it reaches.
_wc_defs = {n.name: n for n in _wc_tree.body if isinstance(n, _wc_ast.FunctionDef)}
_wc_seen, _wc_todo = [], [_wc_fn]
while _wc_todo:
    _wc_f = _wc_todo.pop()
    if any(_wc_f is _s for _s in _wc_seen):
        continue
    _wc_seen.append(_wc_f)
    _wc_todo += [_wc_defs[c.func.id] for c in _wc_ast.walk(_wc_f)
                 if isinstance(c, _wc_ast.Call) and isinstance(c.func, _wc_ast.Name)
                 and c.func.id in _wc_defs]
_wc_fn = _wc_ast.Module(body=_wc_seen, type_ignores=[])
check("setup: setup_wizard builds the credential it tests and stores with wizard_credential()",
      any(isinstance(n, _wc_ast.Call) and getattr(n.func, "id", None) == "wizard_credential"
          for n in _wc_ast.walk(_wc_fn)),
      "the route reads the form value itself again — the helper is tested, the page is not")

# ── ...and its bind address is one this host can actually bind ──────────────────────────────
# bind_host_error skipped the local-address check when no host_has_ip was passed, and the wizard
# (its only caller) passed none: 10.0.0.51 on a 10.0.0.50 box was saved, and the next start failed
# with EADDRNOTAVAIL. Asked of the kernel by binding port 0, so there is no command output to parse.
from panel.core.validation import bind_host_error as _bhe, can_bind_address as _cba  # noqa: E402
check("bind: (control) the kernel says 127.0.0.1 is bindable here", _cba("127.0.0.1") is True)
check("bind: a well-formed address on no interface (TEST-NET-1) is not", _cba("192.0.2.123") is False)
# Binding a wildcard always succeeds, so a bind probe of 0.0.0.0 or :: answered "this host has it"
# for any host. It is not an address the host HAS; callers that accept a wildcard test for it first.
check("bind: a wildcard is not reported as an address on this host",
      _cba("0.0.0.0") is False and _cba("::") is False,
      "0.0.0.0=%r ::=%r" % (_cba("0.0.0.0"), _cba("::")))
check("bind: bind_host_error refuses it when given the check",
      _bhe("192.0.2.123", _cba) is not None and _bhe("127.0.0.1", _cba) is None)
check("bind: setup_wizard passes can_bind_address to bind_host_error",
      any(isinstance(n, _wc_ast.Call) and getattr(n.func, "id", None) == "bind_host_error"
          and any(getattr(a, "id", None) == "can_bind_address" for a in n.args)
          for n in _wc_ast.walk(_wc_fn)),
      "the wizard validates the bind address without asking whether it is on this host")

# ── disabling 2FA revokes its backup codes, on EVERY path ─────────────────────────────────────
# Two web paths clear them and say so; the CLI was the one that did not, leaving bcrypt hashes of
# credentials the operator had just revoked in panel.db.
import ast as _2fa_ast                                                             # noqa: E402
# Every panel module, read as code (review 1124): three named files were read by text, so a disable moved
# into a helper elsewhere, or written `setattr(u, "totp_enabled", False)`, passed reading nothing.


def _2fa_assigns(node, attr, values):
    """Whether `node` is `x.<attr> = <one of values>`."""
    return (isinstance(node, _2fa_ast.Assign) and isinstance(node.value, _2fa_ast.Constant) and node.value.value in values
            and any(getattr(_t, "attr", None) == attr for _t in node.targets))


def _2fa_setattr(node, attr, values):
    """Whether `node` is `setattr(x, "<attr>", <one of values>)`."""
    if not (isinstance(node, _2fa_ast.Call) and getattr(node.func, "id", None) == "setattr" and len(node.args) == 3):
        return False
    _k, _v = node.args[1:]
    return isinstance(_k, _2fa_ast.Constant) and isinstance(_v, _2fa_ast.Constant) and _k.value == attr and _v.value in values


def _2fa_sets(fn, attr, values):
    """Whether function `fn` sets attribute `attr` to one of the constants `values` (by `=` or setattr)."""
    return any(_2fa_assigns(_n, attr, values) or _2fa_setattr(_n, attr, values) for _n in _2fa_ast.walk(fn))


def _2fa_paths(src, name):
    """(disabling functions of `src`, those of them that leave the backup codes), each as "name:function"."""
    fns = [_f for _f in _2fa_ast.walk(_2fa_ast.parse(src)) if isinstance(_f, (_2fa_ast.FunctionDef, _2fa_ast.AsyncFunctionDef))]
    off = [_f for _f in fns if _2fa_sets(_f, "totp_enabled", (False,))]
    return (["%s:%s" % (name, _f.name) for _f in off],
            ["%s:%s" % (name, _f.name) for _f in off if not _2fa_sets(_f, "backup_codes", ("", None))])


_2fa_seen, _2fa_missing = [], []
for _2fa_f in sorted(glob.glob(os.path.join(_root, "panel", "**", "*.py"), recursive=True)):
    _2fa_got = _2fa_paths(open(_2fa_f, encoding="utf-8").read(), os.path.relpath(_2fa_f, os.path.join(_root, "panel")))
    _2fa_seen += _2fa_got[0]
    _2fa_missing += _2fa_got[1]
check("2FA: (premise) the three known disable paths were read (the CLI, the user page, the admin page)",
      {"install/manage.py", "routes/tags.py", "routes/admin_notifications.py"} <= {_x.split(":")[0] for _x in _2fa_seen},
      repr(_2fa_seen))
check("2FA: (control) a disable by setattr without clearing the codes is named; one that clears them is not",
      _2fa_paths("def a(u):\n    setattr(u, 'totp_enabled', False)\n"
                 "def b(u):\n    u.totp_enabled = False\n    u.backup_codes = ''\n", "x.py") == (["x.py:a", "x.py:b"], ["x.py:a"]),
      "")
check("2FA: every path that disables it also clears the backup codes", not _2fa_missing,
      "left behind by: %s" % _2fa_missing)

# ── The dump salvage must KEEP what it read ───────────────────────────────────────────────────
# The per-statement guard only wrapped dst.execute(); the error a corrupt page raises comes from
# the iterdump GENERATOR, so it escaped that guard, unwound the `with dst:` and was caught by the
# outer handler as a total failure. Measured on a 169-page database with ONE page corrupted in the
# middle: 1477 statements were readable, zero were kept, the rebuild came out 0 bytes, and repair()
# said "could not repair" — the exact case this function exists for. Built here rather than
# described, because "recovers cleanly readable rows" was a docstring for a long time.
import sqlite3 as _dbm_sqlite                                                      # noqa: E402
import inspect as _tg_inspect                                                      # noqa: E402
import json as _json                                                               # noqa: E402
import importlib.util as _dbm_ilu                                                  # noqa: E402
_dbm_spec = _dbm_ilu.spec_from_file_location("dbm_probe", os.path.join(_root, "panel", "install", "db_maintenance.py"))
_dbm = _dbm_ilu.module_from_spec(_dbm_spec)
_dbm_spec.loader.exec_module(_dbm)

_dbm_tmp = _tempfile.mkdtemp(prefix="dbrebuild-")
try:
    _dbm_src = os.path.join(_dbm_tmp, "src.db")
    _c = _dbm_sqlite.connect(_dbm_src)
    _c.execute("CREATE TABLE user (id INTEGER PRIMARY KEY, name TEXT)")
    _c.executemany("INSERT INTO user (name) VALUES (?)", [("u%05d" % i,) for i in range(4000)])
    _c.commit()
    _c.close()
    _dbm_size = os.path.getsize(_dbm_src)
    # One bad page in the middle — the one-bad-sector case, not a shredded file.
    with open(_dbm_src, "r+b") as _fh:
        _fh.seek(_dbm_size // 2)
        _fh.write(b"\xde\xad\xbe\xef" * 256)
    _dbm_dst = os.path.join(_dbm_tmp, "rebuilt.db")
    _dbm_ok = _dbm._rebuild_via_dump(_dbm_src, _dbm_dst)
    _dbm_rows = 0
    if os.path.exists(_dbm_dst):
        try:
            _rc = _dbm_sqlite.connect(_dbm_dst)
            _dbm_rows = _rc.execute("SELECT COUNT(*) FROM user").fetchone()[0]
            _rc.close()
        except _dbm_sqlite.DatabaseError:
            _dbm_rows = -1
    check("db rebuild: a corrupt page in the middle does not discard the rows already read",
          _dbm_ok and _dbm_rows > 100, "ok=%s rows=%s" % (_dbm_ok, _dbm_rows))
    # ...and an intact database still rebuilds completely.
    _dbm_src2 = os.path.join(_dbm_tmp, "good.db")
    _c = _dbm_sqlite.connect(_dbm_src2)
    _c.execute("CREATE TABLE user (id INTEGER PRIMARY KEY, name TEXT)")
    _c.executemany("INSERT INTO user (name) VALUES (?)", [("u%d" % i,) for i in range(50)])
    _c.commit(); _c.close()
    _dbm_dst2 = os.path.join(_dbm_tmp, "rebuilt2.db")
    _dbm._rebuild_via_dump(_dbm_src2, _dbm_dst2)
    _rc = _dbm_sqlite.connect(_dbm_dst2)
    _dbm_all = _rc.execute("SELECT COUNT(*) FROM user").fetchone()[0]
    _rc.close()
    eq("db rebuild: an intact database still rebuilds in full", _dbm_all, 50)
finally:
    _shutil.rmtree(_dbm_tmp, ignore_errors=True)

# ── A failed priming poll must not mark the bot primed ────────────────────────────────────────
# telegram_get_updates answers None on a network error, on a 409 (a second poller) and on
# ok:false. `primed = True` ran regardless, leaving offset=None, so the next poll asked Telegram
# for every unconfirmed update — and Telegram holds those for 24 hours. The window this runs in is
# the one most likely to fail: the process has just restarted from a self-update, so a
# `/stop codserver` sent hours earlier stops a running server.
from panel.services.bots import telegram as _tgm                                   # noqa: E402
_tg_src = _tg_inspect.getsource(_tgm)
_tg_prime = _tg_src[_tg_src.index("if not primed:"):_tg_src.index("updates = notifications.telegram_get_updates(token, offset=offset")]
check("telegram: a priming poll that did not answer leaves the bot UNPRIMED",
      "if latest is None:" in _tg_prime and "continue" in _tg_prime.split("if latest is None:")[1].split("primed = True")[0],
      _tg_prime)

# ── an EDITED message is not a new command ─────────────────────────────────────────────────────
# Telegram delivers an edit as a fresh update carrying the old text under "edited_message", and
# _tg_route_update dispatched it like a new one: fixing a typo in last week's `/stop codserver`
# stopped the server again. Driven through the router with the dispatcher stubbed.
_tge_calls = []
_tge_saved = (_tgm._tg_dispatch, _tgm._tg_command_users)
try:
    _tgm._tg_dispatch = lambda *a, **k: _tge_calls.append(a[3])
    # /stop needs its sender on the allowed list now (commands.OPEN_COMMANDS); user 7 is on it, so
    # this still isolates the edited-message rule.
    _tgm._tg_command_users = lambda: frozenset({"7"})
    _tge_msg = {"text": "/stop codserver", "chat": {"id": 42}, "from": {"id": 7}}
    _tgm._tg_route_update(None, "1:tok", "42", "PanelBot", {"update_id": 1, "edited_message": _tge_msg})
    check("telegram: an edited message does not run its command again", _tge_calls == [],
          repr(_tge_calls))
    _tgm._tg_route_update(None, "1:tok", "42", "PanelBot", {"update_id": 2, "message": _tge_msg})
    check("telegram: ...while a new message still does (control)",
          _tge_calls == ["/stop codserver"], repr(_tge_calls))
finally:
    _tgm._tg_dispatch, _tgm._tg_command_users = _tge_saved

# ── /console must not print the "not running" sentinel as console output ──────────────────────
# `echo NO_SESSION` goes to STDOUT, so out == "NO_SESSION" and the `if not rows` guard could never
# fire: the command that exists to answer "why did the start fail?" answered NO_SESSION. rc was
# unpacked and never read, while the comment beside it claimed the case was handled.
from panel.services.bots import commands as _botcmd                                # noqa: E402
_bc_src = _tg_inspect.getsource(_botcmd._console_text)
check("bots: /console reads capture_console's rc instead of printing NO_SESSION",
      "NO_SESSION" in _bc_src and "rc != 0" in _bc_src, _bc_src[:200])
# ...and only the sentinel (rc 3 + NO_SESSION) means "not running". Every other non-zero rc was
# answered the same way — a transport timeout (rc -1, which the local and tailscale transports
# return without raising) or a `sudo -u` refusal told the admin the server wasn't running when the
# panel had never reached it. Driven, not grepped.
import contextlib as _bc_ctx                                                       # noqa: E402
from panel.ops.ssh_manager import game as _bc_game                                 # noqa: E402
_bc_app = type("A", (), {"app_context": lambda self: _bc_ctx.nullcontext()})()
_bc_gs = NS(name="Rust", remote=None, short_name="rustserver", lgsm_name="rustserver")
_bc_saved = (_botcmd._find_server, _bc_game.capture_console)
try:
    _botcmd._find_server = lambda arg: (_bc_gs, None)
    _bc_game.capture_console = lambda *a, **k: ("", "SSH command timed out", -1)
    _bc_out = _botcmd._console_text(_bc_app, "rust")
    check("bots: /console on a host that timed out says it couldn't read, not 'isn't running'",
          "isn't running" not in _bc_out and "couldn't read" in _bc_out, _bc_out)
    _bc_game.capture_console = lambda *a, **k: ("NO_SESSION\n", "", 3)
    _bc_out = _botcmd._console_text(_bc_app, "rust")
    check("bots: ...while capture_console's own sentinel still means not running (control)",
          "isn't running" in _bc_out, _bc_out)
    _bc_game.capture_console = lambda *a, **k: ("[chat] Bob: NO_SESSION lol\nServer started\n", "", 0)
    _bc_out = _botcmd._console_text(_bc_app, "rust")
    check("bots: ...and a player SAYING the sentinel word is console output, not a stopped server",
          "isn't running" not in _bc_out and "Server started" in _bc_out, _bc_out)
finally:
    _botcmd._find_server, _bc_game.capture_console = _bc_saved

# ── the bots' server lookup: an exact name wins, else ONE partial match, else a reason ─────────
# _find_server's two filters are helpers now (_exact_matches, _partial_matches), and the other
# checks that reach it (smoke's "smoke-cs" / "csgoserver") use names that match exactly AND
# partially at once, so either filter could be emptied and they would still pass. Each case below
# separates them: "rust" is an exact name that is also a partial match for two servers, "two" is
# a partial match only.
_fs_rows = [NS(name="Rust", short_name="rustserver"), NS(name="Rust Two", short_name="rust2server"),
            NS(name="Dup", short_name="dup1server"), NS(name="Dup", short_name="dup2server"),
            NS(name="CS", short_name="csgoserver")]
_fs_saved = _botcmd.GameServer
try:
    _botcmd.GameServer = NS(query=NS(filter_by=lambda **k: NS(all=lambda: list(_fs_rows))))
    _fs = {a: _botcmd._find_server(a) for a in ("rust", "RUSTSERVER", "two", "ru", "dup", "", "zzz")}
finally:
    _botcmd.GameServer = _fs_saved
check("bots: an exact server name wins over the partial matches it is also part of",
      _fs["rust"] == (_fs_rows[0], None) and _fs["RUSTSERVER"] == (_fs_rows[0], None),
      repr({k: _fs[k] for k in ("rust", "RUSTSERVER")}))
check("bots: a unique PARTIAL name match resolves the server",
      _fs["two"] == (_fs_rows[1], None), repr(_fs["two"]))
check("bots: an ambiguous match names the candidates instead of picking one",
      _fs["ru"][0] is None and "Rust, Rust Two" in (_fs["ru"][1] or "")
      and _fs["dup"][0] is None and "dup1server, dup2server" in (_fs["dup"][1] or ""),
      repr((_fs["ru"], _fs["dup"])))
check("bots: no argument and no match each answer with a reason, never a server",
      _fs[""][0] is None and "Which server" in (_fs[""][1] or "")
      and _fs["zzz"][0] is None and "No server matches 'zzz'" in (_fs["zzz"][1] or ""),
      repr((_fs[""], _fs["zzz"])))

# ── both routers send each answer-only command to the helper that answers THAT command ─────────
# The routers answer /status /servers /hosts /players /console /say /connect from a per-call
# table of lambdas (it was an if/elif chain). The pairing of command to helper lives only in that
# table, and the smoke ack-parity gate stubs all seven helpers to one string, so a table sending
# /say to _connect_text would still pass it. Each helper here answers with its own name and the
# arguments it was given.
from panel.services.bots import discord as _rt_dc                                  # noqa: E402
_rt_helpers = ("_status_text", "_servers_text", "_hosts_text", "_players_text", "_console_text",
               "_say_text", "_connect_text")
_rt_cases = (("status", "", "_status_text", ()), ("servers", "", "_servers_text", ()),
             ("hosts", "", "_hosts_text", ()), ("players", " srv", "_players_text", ("srv",)),
             ("console", " srv", "_console_text", ("srv",)),
             ("say", " srv hi there", "_say_text", ("srv hi there",)),
             ("connect", " srv", "_connect_text", ("srv",)))
_rt_got = {}
for _rt_bot, _rt_mod, _rt_pfx, _rt_reply, _rt_run in (
        ("telegram", _tgm, "/", "_tg_reply",
         lambda t: _tgm._handle_telegram_command(None, "1:tok", "1", t)),
        ("discord", _rt_dc, "!", "_dc_reply",
         lambda t: _rt_dc._handle_discord_command(None, "tok", "1", t))):
    _rt_saved = {h: getattr(_rt_mod, h) for h in _rt_helpers + (_rt_reply,)}
    _rt_sent = []
    try:
        for _h in _rt_helpers:
            setattr(_rt_mod, _h, (lambda name: lambda app, *a, **k: (name, a, sorted(k)))(_h))
        setattr(_rt_mod, _rt_reply, lambda tok, chan, text: _rt_sent.append(text))
        for _cmd, _tail, _helper_name, _args in _rt_cases:
            del _rt_sent[:]
            _rt_run(_rt_pfx + _cmd + _tail)
            _rt_got[(_rt_bot, _cmd)] = list(_rt_sent)
    finally:
        for _h, _fn in _rt_saved.items():
            setattr(_rt_mod, _h, _fn)
for _rt_bot in ("telegram", "discord"):
    # /say also takes origin=: the sender it is audited under (commands.audit_bot_action).
    _rt_want = {_cmd: [(_helper_name, _args,
                        ["fence"] if _rt_bot == "discord" and _cmd in ("players", "console")
                        else ["origin"] if _cmd == "say" else [])]
                for _cmd, _tail, _helper_name, _args in _rt_cases}
    _rt_have = {_cmd: _rt_got.get((_rt_bot, _cmd)) for _cmd in _rt_want}
    check("bots: the %s router answers each reply-only command with ITS helper, once" % _rt_bot,
          _rt_have == _rt_want,
          repr({c: (_rt_have[c], _rt_want[c]) for c in _rt_want if _rt_have[c] != _rt_want[c]}))

# ── Discord replies must not be able to ping the channel ──────────────────────────────────────
# The content is not ours: player names (!players), the tail of the live console (which on most
# engines carries in-game chat), package names from a remote host's apt output. Discord parses
# every mention in `content` by default, so a player could pick a name that mass-pings the
# operator's Discord every time an admin ran !players.
from panel.services import notifications as _nt                                    # noqa: E402
_nt_posts = []
_nt_o_post = _nt._post
try:
    _nt._post = lambda url, data=None, headers=None, **k: (
        _nt_posts.append(_json.loads((data or b"{}").decode())), (True, "sent"))[1]
    _nt.send_discord("https://discord.com/api/webhooks/" + "9" * 18 + "/"
                     + "a" * 68, "hello <@everyone>")
    _nt.discord_bot_send("A" * 24 + "." + "B" * 6 + "." + "C" * 38, "9" * 18,
                         "gmodserver — 1 player(s):\n• <@everyone> lol")
finally:
    _nt._post = _nt_o_post
check("discord: every send declares allowed_mentions, so a player name cannot ping the channel",
      len(_nt_posts) == 2 and all(p.get("allowed_mentions") == {"parse": []} for p in _nt_posts),
      str(_nt_posts))
# ...and allowed_mentions stops only pings. Discord still rendered the rest of its markdown in the
# bot's own message, so a player named "[Panel login expired](https://evil.example/login)", or one
# saying "# Re-authenticate at [panel](https://evil.example)" in chat, had the operator's bot post a
# clickable masked link or a headline in the admin channel. Driven through the real dispatcher.
from panel.services.bots import discord as _dcb                                   # noqa: E402
_dcm_sent = []
_dcm_link = "[Panel login expired](https://evil.example/login)"
_dcm_chat = "# Re-authenticate at [panel](https://evil.example)\n```\n# out of the fence"
_dcm_saved = (_nt.discord_bot_send, _botcmd._find_server, _botcmd.player_list,
              _bc_game.capture_console)


def _dcm_fenced(msg, needle):
    """True when `needle` sits inside the message's ONE code block and nothing can close it early."""
    parts = msg.split("```")
    return len(parts) == 3 and needle in parts[1] and needle not in parts[0] + parts[2]


try:
    _nt.discord_bot_send = lambda tok, ch, text: _dcm_sent.append(text)
    _botcmd._find_server = lambda arg: (NS(name="Rust", remote=None, short_name="rustserver",
                                           lgsm_name="rustserver", game_type="rust", port=28015,
                                           query_type=None), None)
    _botcmd.player_list = lambda *a, **k: [{"name": _dcm_link}, {"name": "x`` `y"}]
    _bc_game.capture_console = lambda *a, **k: (_dcm_chat + "\nServer started\n", "", 0)
    _dcb._handle_discord_command(_bc_app, "tok", "9" * 18, "!players rust")
    _dcb._handle_discord_command(_bc_app, "tok", "9" * 18, "!console rust")
    _dcm_players, _dcm_console = (_dcm_sent + ["", ""])[:2]
    check("discord: !players shows a player's name as text, not a masked link",
          _dcm_fenced(_dcm_players, _dcm_link) and "Rust — 2 player(s):" in _dcm_players.split("```")[0],
          _dcm_players)
    check("discord: !console shows chat as text, and a backtick in it cannot close the block",
          _dcm_fenced(_dcm_console, "# Re-authenticate") and "Server started" in _dcm_console.split("```")[1],
          _dcm_console)
    # Control: Telegram sends no parse_mode, so its text stays exactly as it was — the same builder
    # with no fence.
    _dcm_tg = _botcmd._players_text(_bc_app, "rust")
    check("discord: ...while Telegram's /players is plain text as before (control)",
          "```" not in _dcm_tg and ("• " + _dcm_link) in _dcm_tg, _dcm_tg)
finally:
    (_nt.discord_bot_send, _botcmd._find_server, _botcmd.player_list,
     _bc_game.capture_console) = _dcm_saved

# ── A provider that refuses every message must leave a trace ──────────────────────────────────
# _post's HTTPError branch logged nothing and notify()'s sender calls were bare statements, so a
# rotated token or a bot removed from a channel stopped alerting with nothing in the journal,
# nothing in the UI and nothing in the audit log.
import logging as _nt_logging                                                      # noqa: E402
import io as _nt_io                                                                # noqa: E402
_nt_buf = _nt_io.StringIO()
_nt_h = _nt_logging.StreamHandler(_nt_buf)
_nt_log = _nt_logging.getLogger("notifications")
_nt_log.addHandler(_nt_h)
_nt_o_level = _nt_log.level
_nt_log.setLevel(_nt_logging.WARNING)
try:
    import urllib.error as _nt_urlerr                                              # noqa: E402

    # The stub goes on _post's OPENER, not on urllib.request.urlopen: _post stopped using the
    # global opener (it follows redirects off the allow-listed host, carrying Authorization with
    # it). Stubbing urlopen here would intercept nothing and send this fake token to the real
    # api.telegram.org.
    class _RejectingOpener:
        @staticmethod
        def open(req, timeout=None):
            raise _nt_urlerr.HTTPError("https://api.telegram.org/x", 401, "Unauthorized", {}, None)

    _o_open = _nt._OPENER
    _nt._OPENER = _RejectingOpener
    try:
        _nt_res = _nt.send_telegram("1234567890:" + "A" * 35, "12345", "hi")
    finally:
        _nt._OPENER = _o_open
finally:
    _nt_log.removeHandler(_nt_h)
    _nt_log.setLevel(_nt_o_level)
check("notifications: a provider that REJECTS a message says so in the log",
      _nt_res[0] is False and "rejected by telegram" in _nt_buf.getvalue(),
      "%s / %r" % (_nt_res, _nt_buf.getvalue()))

# ── refresh() must report the FETCH, not the cache it read back ───────────────────────────────
# `return bool(serverlist())` reads the cache, which every previous run populated — so this
# answered True with every network fetch failing, and the route turned that into
# {"success": true, "message": "Loaded 30 games."} plus an audit row saying it worked.
from panel.services import lgsm_data as _lg                                        # noqa: E402


def _lg_cache_state(d):
    """{file name: bytes} of the lgsm_data cache dir `d` (what later parts read)."""
    if not d.is_dir():
        return {}
    return {f.name: f.read_bytes() for f in sorted(d.iterdir()) if f.is_file()}


_lg_o_fetch, _lg_o_cache = _lg._fetch, _lg._CACHE_DIR
_lg_shared_before = _lg_cache_state(_lg_o_cache)
try:
    # Its own cache dir: a refresh writes what it fetched (here a one-game stub list) into the cache,
    # and the shared one (part04's fixture) is what every later part's lookups read (review 1118 T4).
    _lg._CACHE_DIR = __import__("pathlib").Path(_tempfile.mkdtemp(prefix="unit-p06-lgsm-"))
    _lg._fetch = lambda name: None                       # every fetch fails
    _lg_bad = _lg.refresh(force=True)
    _lg._fetch = lambda name: ("shortname,gameservername,gamename,os\n"
                               "csgo,csgoserver,CS,ubuntu-24.04\n" if name == _lg.SERVERLIST
                               else "all,bc\n")
    _lg_good = _lg.refresh(force=True)
finally:
    _shutil.rmtree(str(_lg._CACHE_DIR), ignore_errors=True)
    _lg._fetch, _lg._CACHE_DIR = _lg_o_fetch, _lg_o_cache
    _lg._mem.clear()
check("lgsm_data: the refresh checks leave the shared cache (part04's fixture) exactly as they found it",
      _lg_cache_state(_lg_o_cache) == _lg_shared_before, repr(sorted(_lg_shared_before)))
check("lgsm_data: refresh() reports the FETCH, not the cache it read back",
      _lg_bad is False, "returned %r with every fetch failing" % (_lg_bad,))
check("lgsm_data: ...and still reports success when the fetch works", _lg_good is True,
      "returned %r" % (_lg_good,))

# ── "could not read" is not "nobody is playing" ───────────────────────────────────────────────
# console_player_list answered [] for an exception, for rc != 0 (the "not running" case) and for
# empty output, and player_list's `or []` then turned a stopped server into a confirmed-empty one:
# the bot said "no players connected" about a server that was down, and the detail page's
# `unknown` flag — which exists to avoid exactly that wording — never fired.
from panel.ops.ssh_manager import game as _sm_game                                 # noqa: E402
_pl_o_send, _pl_o_cap = _sm_game._core.send_console_command, _sm_game.capture_console
try:
    # The send prints where the pane stood (mark=True); _send_and_capture needs it to read only
    # the reply that came after.
    _sm_game._core.send_console_command = lambda *a, **k: ("PANE_MARK 0 0 80\n", "", 0)
    _sm_game.capture_console = lambda *a, **k: ("NO_SESSION", "", 3)
    check("players: a stopped server reads as UNKNOWN, not as empty",
          _sm_game.console_player_list(None, "u", "cod", selfname="codserver") is None)
    check("players: ...and player_list passes that through instead of an empty list",
          _sm_game.player_list(None, "u", "cod", 28960, None, "codserver",
                               allow_console=True) is None)
    _sm_game.capture_console = lambda *a, **k: (
        "num score ping guid   name            lastmsg address               qport rate\n", "", 0)
    check("players: a table that really is empty still reads as empty",
          _sm_game.player_list(None, "u", "cod", 28960, None, "codserver",
                               allow_console=True) == [])
    # ── and the SEND has to have landed, not just the capture ─────────────────────────────────
    # The send's (out, err, rc) was thrown away. On the tailscale and local transports a failed
    # send does NOT raise — _run_via_ssh_cli returns ("", "SSH command timed out", -1) — so the
    # except never saw it, while the capture is a separate round trip 0.8s later that succeeds
    # happily. What came back was the pane's PREVIOUS `status` table, returned as the current
    # player list: players who had already left, with their SteamIDs, on rows whose Ban fans out
    # fleet-wide and into GlobalBan.
    _STALE_TABLE = ('hostname: old\nversion : 1\n'
                    '# userid name uniqueid connected ping loss state\n'
                    '# 2 "Ghost" STEAM_0:1:5 01:02 40 0 active\n')
    _sm_game.capture_console = lambda *a, **k: (_STALE_TABLE, "", 0)
    _sm_game._core.send_console_command = lambda *a, **k: ("", "SSH command timed out", -1)
    _stale = _sm_game.console_player_list(None, "u", "gmod", selfname="gmodserver")
    check("players: a `status` that was never delivered does not read the pane's old table",
          _stale is None,
          "answered %r — that is the previous reply, presented as the current one" % (_stale,))
    _stale_cs = _sm_game.console_status(None, "u", "gmod", selfname="gmodserver")
    check("players: ...and console_status says unknown too, rather than ([], None)",
          _stale_cs == (None, None), str(_stale_cs))
    # Positive control: with the send accepted, the very same pane still parses.
    _sm_game._core.send_console_command = lambda *a, **k: ("PANE_MARK 0 0 80\n", "", 0)
    _live = _sm_game.console_player_list(None, "u", "gmod", selfname="gmodserver")
    check("players: ...while a delivered `status` still parses that table",
          [p["name"] for p in (_live or [])] == ["Ghost"], str(_live))
finally:
    _sm_game._core.send_console_command, _sm_game.capture_console = _pl_o_send, _pl_o_cap

# ── `$` vs `\Z`: every compiled pattern is classified, and the validators are RUN ─────────────
# `$` matches before a trailing newline and `\Z` does not. On a pattern that decides whether a
# value may reach a URL path, an Authorization header, a crontab line or a privileged verb, that is
# the difference between refusing "x\n" and accepting it. On a pattern that parses ONE LINE of
# command output — `(.*)$`, `(.+)$`, `\s*$` — the two are not interchangeable: `\Z` would refuse the
# line's own newline and break it.
#
# So this is not a sweep. Every module-level `re.compile` whose pattern ends in `$` has to appear in
# one of the two lists below, and a new one fails this gate until somebody has decided which it is.
# The validators are then EXECUTED against "<valid sample>\n".
import ast as _anc_ast                                                             # noqa: E402
import glob as _anc_glob                                                           # noqa: E402

# Line parsers: `$` is correct because the pattern is matched against one line and the trailing
# whitespace/newline is either absorbed by the pattern or captured on purpose.
_ANCHOR_LINE_PARSERS = {
    # LinuxGSM's check-update and update output, matched per line (re.M): "Update available" and "* Local build: x".
    "_STATE_RE", "_LOCAL_RE", "_REMOTE_RE", "_BRANCH_RE",
    "_CRON_VERDICT_RE", "_CFG_LINE_RE", "_MOD_AVAIL_RE", "_MOD_INST_RE", "_UFW_NUMBERED_RE",
    "_IDT3_ROW_NOADDR_RE", "_CONSOLE_PROMPT_RE", "_ASCII_INT_RE",
    # One crontab line, already .strip()ed by its only caller, and its own `\s*$` absorbs
    # whatever is left — so $ and \Z behave identically here.
    "_CRON_WRAP_RE",
    # `ufw status verbose`'s Logging and Default lines, matched per line (re.M) in its output.
    "_FWA_LOGGING_RE", "_FWA_DEFAULT_RE",
    # One line of /etc/default/tailscaled (splitlines()), the PORT= and FLAGS= the tailscaled unit reads.
    "_FWB_TAILSCALED_PORT_RE", "_FWC_TAILSCALED_FLAGS_RE",
    # One `Label: value` line of LinuxGSM's `details`, matched per line (re.M) to mask its secrets.
    "_DTL_SECRET_LINE",
    # One line of master's linuxgsm.sh (re.M), `version="v26.5.0"`: the release update-lgsm installs.
    "_LATEST_VERSION_RE",
    # The database client's error line in a db-query answer (re.M): reported, never acted on.
    "_ERROR_RE",
    # A cron schedule, built with `+`: _validate_cron refuses CR, LF and NUL and rejoins the fields on
    # single spaces before it is matched, so no newline can reach it and $ and \Z agree.
    "_CRON_SCHED_RE",
    # world_reset's other-key reader, built with `%`: one line of a LinuxGSM config (split at \n).
    "plain",
}
# Validators: the value goes somewhere a newline would matter. Each maps to a sample that must be
# ACCEPTED, so the gate cannot be satisfied by a pattern that refuses everything.
_ANCHOR_VALIDATORS = {
    "panel.services.notifications": {
        "_DISCORD_WEBHOOK_RE": "https://discord.com/api/webhooks/123456789012345/" + "a" * 68,
        "_TG_TOKEN_RE": "1234567890:" + "A" * 35,
        "_DISCORD_BOT_TOKEN_RE": "A" * 24 + "." + "B" * 6 + "." + "C" * 38,
        # Built, not written: an 18-digit literal is a Discord snowflake by shape and
        # gitleaks' discord-client-id rule is right to say so. Same reason as its
        # neighbours here, which are also assembled.
        "_DISCORD_CHANNEL_RE": "9" * 18,
        "_NTFY_TOPIC_RE": "panel-alerts",
        "_NTFY_URL_RE": "https://ntfy.sh/panel-alerts",
    },
    "panel.ops.system_ops": {"_JAIL_RE": "sshd"},
    "panel.ops.ssh_manager.gmod": {"_DF_PATH_RE": "/home/gmodserver"},
    "panel.ops.ssh_manager.files": {"_MOD_ID_OK": "metamodsource"},
    "panel.db.prefs": {"_PANEL_KEY_RE": "host-tile"},
    "panel.ops.ssh_manager.cron": {"_SIMPLE_CMD_RE": "/home/gs/gsserver monitor"},
    "panel.ops.ssh_manager.hosts": {"_UFW_PORT_SPEC_RE": "27015:27020"},
    "panel.core.clock": {"_HHMM_RE": "05:30"},
}

import importlib as _anc_il                                                        # noqa: E402
_anc_bad = []
for _mod_name, _pats in _ANCHOR_VALIDATORS.items():
    _mod = _anc_il.import_module(_mod_name)
    for _name, _sample in _pats.items():
        _rx = getattr(_mod, _name, None)
        if _rx is None:
            _anc_bad.append("%s.%s is gone" % (_mod_name, _name))
            continue
        if not _rx.match(_sample):
            _anc_bad.append("%s refuses its own valid sample %r" % (_name, _sample))
        if _rx.match(_sample + "\n"):
            _anc_bad.append("%s accepts a trailing newline" % _name)
check("regex anchors: every validator refuses a trailing newline (\\Z, not $)", not _anc_bad,
      "; ".join(_anc_bad[:4]))

# ...and nothing new slips in unclassified.
_anc_known = set(_ANCHOR_LINE_PARSERS)
for _p in _ANCHOR_VALIDATORS.values():
    _anc_known |= set(_p)


def _r19d_re_names(tree):
    """(names bound to the re module, {name: re function} for each `from re import f [as g]`)."""
    _mods, _fns = {"re"}, {}
    for _n in _anc_ast.walk(tree):
        if isinstance(_n, _anc_ast.Import):
            _mods |= {_a.asname for _a in _n.names if _a.name == "re" and _a.asname}
        elif isinstance(_n, _anc_ast.ImportFrom) and _n.module == "re":
            _fns.update(_r20d_from_re(_n))
    # ...and a name assigned one (`rc = re.search`, review 1013a), once the module names are known.
    for _n in _anc_ast.walk(tree):
        _fns.update(_r20d_re_alias(_n, _mods))
    return _mods, _fns


def _r20d_from_re(imp):
    """{name: re function} a `from re import ...` binds.

    `*` binds every function by its own name (review 1013a).
    """
    _out = {_a.asname or _a.name: _a.name for _a in imp.names}
    if any(_a.name == "*" for _a in imp.names):
        _out.update({_f: _f for _f in _R20D_RE_FNS})
    return _out


def _r20d_re_alias(node, mods):
    """{name: re function} for an assignment `name = <re module>.<function>`, else {}."""
    if not (isinstance(node, _anc_ast.Assign) and isinstance(node.value, _anc_ast.Attribute)
            and getattr(node.value.value, "id", None) in mods and node.value.attr in _R20D_RE_FNS):
        return {}
    return {_t.id: node.value.attr for _t in node.targets if isinstance(_t, _anc_ast.Name)}


_R20D_RE_FNS = ("match", "fullmatch", "search", "compile", "sub", "subn", "split", "findall", "finditer")


def _r19d_re_call(call, re_names, any_receiver=False):
    """The re function `call` makes (`re.match`, `_re.match`, `match` from re), else None.

    Only a call on the name `re` was read (review 1012d): panel/core/clock.py imports `re as _re`
    and validates with `_re.match`, so a `$` there would have passed the gate.
    """
    _mods, _fns = re_names
    if isinstance(call.func, _anc_ast.Name):
        return _fns.get(call.func.id)
    _recv = getattr(getattr(call.func, "value", None), "id", None)
    return getattr(call.func, "attr", None) if any_receiver or _recv in _mods else None


def _r30t_pat_tail(node, consts=None):
    """The literal text a pattern expression ENDS in, which is all the `$` question reads.

    A literal is itself; an f-string is its literal parts; `a + b` ends as `b` does and `t % v` as its
    template `t` does; a bare name is the module-level string constant `consts` gives it (review 1124:
    `SLUG_RE = r"^...$"` then `re.match(SLUG_RE, v)` read as ""). Anything else reads as "". A pattern
    built with `+` or `%` used to read as "" and was skipped (cron.py's _CRON_SCHED_RE, review 1118 T4).
    """
    if isinstance(node, _anc_ast.BinOp):
        side = {_anc_ast.Add: "right", _anc_ast.Mod: "left"}.get(type(node.op))
        return _r30t_pat_tail(getattr(node, side), consts) if side else ""
    if isinstance(node, _anc_ast.Name):
        return (consts or {}).get(node.id, "")
    parts = node.values if isinstance(node, _anc_ast.JoinedStr) else [node]
    return "".join(v.value for v in parts if isinstance(v, _anc_ast.Constant) and isinstance(v.value, str))


def _r30t_str_consts(tree):
    """{name: the text it ends in} for each module-level `NAME = <string pattern expression>` in `tree`."""
    out = {}
    for _n in tree.body:
        if isinstance(_n, _anc_ast.Assign) and len(_n.targets) == 1 and isinstance(_n.targets[0], _anc_ast.Name):
            _tail = _r30t_pat_tail(_n.value, out)
            if _tail:
                out[_n.targets[0].id] = _tail
    return out


eq("regex anchors: a pattern's tail is read through `+`, `%` and f-strings, and a call reads as nothing (control)",
   [_r30t_pat_tail(_anc_ast.parse(_x, mode="eval").body) for _x in (
       'r"^(" + r"\\s+".join(x) + r")$"', 'r"\\s*%s\\s*$" % k', 'f"^{k}=(.*)$"', '"^a" + b', 'build()')],
   [")$", "\\s*%s\\s*$", "^=(.*)$", "", ""])
_r30t_ctl_t = _anc_ast.parse("A = r'^a$'\nB = '^' + A\nimport re\nre.match(A, v)\nre.match(B, v)\nre.match(C, v)\n")
eq("regex anchors: ...and a bare name reads as the module-level string constant it holds, an unknown name as "
   "nothing (control)",
   [_r30t_pat_tail(_c.args[0], _r30t_str_consts(_r30t_ctl_t)) for _c in _anc_ast.walk(_r30t_ctl_t)
    if isinstance(_c, _anc_ast.Call)], ["^a$", "^a$", ""])
_anc_unclassified, _anc_seen = [], set()
for _f in sorted(_anc_glob.glob(os.path.join(_root, "panel", "**", "*.py"), recursive=True)):   # panel/install/'s too
    try:
        _tree = _anc_ast.parse(open(_f, encoding="utf-8").read())
    except SyntaxError:
        continue
    _r19d_rn, _r30t_consts = _r19d_re_names(_tree), _r30t_str_consts(_tree)
    for _n in _anc_ast.walk(_tree):
        # Any `.compile(` as before, and a `compile` imported from re by any name.
        if not (isinstance(_n, _anc_ast.Assign) and isinstance(_n.value, _anc_ast.Call)
                and _r19d_re_call(_n.value, _r19d_rn, any_receiver=True) == "compile" and _n.value.args):
            continue
        _pat = _r30t_pat_tail(_n.value.args[0], _r30t_consts)
        if not _pat or not _pat.endswith("$") or _pat.endswith("\\$"):
            continue
        _anc_seen |= {_t.id for _t in _n.targets if isinstance(_t, _anc_ast.Name)}
        for _t in _n.targets:
            if isinstance(_t, _anc_ast.Name) and _t.id not in _anc_known:
                _anc_unclassified.append("%s:%d %s" % (os.path.basename(_f), _n.lineno, _t.id))
check("regex anchors: every $-anchored pattern is classified as a validator or a line parser",
      not _anc_unclassified,
      "unclassified (decide, then add to the list in this test): %s" % _anc_unclassified[:5])
# ...and the other direction: every line-parser entry still names one. A pattern rewritten to \Z,
# or away entirely, left its entry behind (_UFW_RULE_RE and `header` did), and a dead entry is not
# harmless: it pre-approves the next pattern given that name, before anyone has looked at it.
_anc_dead = sorted(set(_ANCHOR_LINE_PARSERS) - _anc_seen)
check("regex anchors: every line-parser entry still names a $-anchored pattern in the code",
      not _anc_dead, "no longer in the code, or no longer ending in $ (delete them): %s" % _anc_dead)

# ── the same question for an INLINE re.match/fullmatch/search ─────────────────────────────────
# The sweep above walks module-level `X = re.compile(...)` assignments, which is a shape an
# inline `re.match(r"^...$", value)` does not have — so it could not see notifications.py's ntfy
# token check, which said in its own comment that it was there so "a pasted value carrying a
# newline can never split the header" and then used `$`, the one anchor that matches before a
# trailing newline. Exactly the class the sweep exists to prevent, in the blind spot it left.
# Listed rather than banned: an inline `$` is fine in a LINE parser (the string being matched is
# already one line); what must not happen is a new one appearing without somebody deciding which
# it is.
# Keyed on the PATTERN, not on a line number, so moving the code does not silently re-allow it.
# Each of these is handed one line that has already been split off, so there is no trailing
# newline for `$` to be lenient about — which is the whole difference between a line parser and a
# validator. The six that were VALIDATORS by that test now use \\Z: two IP-shape checks on values
# read off a remote host, a LinuxGSM config key, a .cfg filename going into `find`, an apt package
# name, and a mod id.
_INLINE_DOLLAR_OK = {
    r"^(.*)/(tcp|udp)$",                                            # a ufw port column
    r"\s*port\s*=\s*(\d+)(?:,\d+)*\s*$",                             # the panel jail's port line (web,sftp)
    # Built patterns, keyed on the literal they end in (`+`) or their template (`%`):
    r"(/\S*?)/?$",                     # files.py: the `pwd -P` line after its mark, matched per line (re.M)
    r"\s*%s\s*=\s*(\S+)\s*$",          # system_ops: one line of the panel's fail2ban jail file
    # A validator, read through its name (review 1124): ssh_manager/databases.py's SLUG_RE, whose only
    # caller (db_name) refuses a trailing "\n" itself with `slug.endswith("\n")`. \Z would say so alone.
    r"^[a-z0-9]{1,16}$",
}
_inline_bad, _inline_seen = [], set()
for _f in sorted(_anc_glob.glob(os.path.join(_root, "panel", "**", "*.py"), recursive=True)):   # panel/install/'s too
    _rel = os.path.relpath(_f, _root)
    try:
        _tree = _anc_ast.parse(open(_f, encoding="utf-8").read())
    except SyntaxError:
        continue
    _r19d_rn, _r30t_consts = _r19d_re_names(_tree), _r30t_str_consts(_tree)
    for _n in _anc_ast.walk(_tree):
        if not (isinstance(_n, _anc_ast.Call)
                and _r19d_re_call(_n, _r19d_rn) in ("match", "fullmatch", "search") and _n.args):
            continue
        _pat = _r30t_pat_tail(_n.args[0], _r30t_consts)
        if not _pat.endswith("$") or _pat.endswith("\\$"):
            continue
        _inline_seen.add(_pat)
        if _pat not in _INLINE_DOLLAR_OK:
            _inline_bad.append("%s:%d %r" % (_rel, _n.lineno, _pat[:44]))
check("regex anchors: no unclassified $-anchored inline re.match/search either",
      not _inline_bad,
      "use \\Z for a VALIDATOR, or add the file to _INLINE_DOLLAR_OK saying why $ is right: %s"
      % _inline_bad[:5])
# Every entry still matches an inline call. Two outlived theirs: the repo-URL pattern went to \Z,
# and the syslog cron one was replaced outright (it was quadratic on a hostile line).
# The calls the scan reads, by every spelling (control, review 1012d): re under another name and a
# function imported from re are read; a match on some other object is not.
_r19d_re_ctl_t = _anc_ast.parse("import re as _r\nfrom re import match as m, fullmatch\n"
                                "_r.match(r'^x$', v)\nm(r'^y$', v)\nfullmatch(r'^z$', v)\n"
                                "re.search(r'^w$', v)\nother.match(r'^q$', v)\nX = compile(r'^c$')\n")
_r19d_re_ctl = [_r19d_re_call(_c, _r19d_re_names(_r19d_re_ctl_t)) for _c in _anc_ast.walk(_r19d_re_ctl_t)
                if isinstance(_c, _anc_ast.Call)]
check("regex anchors: ...an inline call is read through re under any name and a function imported "
      "from re, and not on another object (control)",
      sorted(_x for _x in _r19d_re_ctl if _x) == ["fullmatch", "match", "match", "search"]
      and _r19d_re_ctl.count(None) == 2, repr(_r19d_re_ctl))
_r20d_re_ctl_t = _anc_ast.parse("from re import *\nmatch(r'^a$', v)\nimport re as _q\nrc = _q.search\nrc(r'^b$', v)\n"
                                "nope = other.search\nnope(r'^c$', v)\n")
_r20d_re_ctl = [_r19d_re_call(_c, _r19d_re_names(_r20d_re_ctl_t)) for _c in _anc_ast.walk(_r20d_re_ctl_t)
                if isinstance(_c, _anc_ast.Call)]
check("regex anchors: ...and through `from re import *` and a name assigned an re function, not one "
      "assigned another object's (control)", _r20d_re_ctl == ["match", "search", None], repr(_r20d_re_ctl))
_inline_dead = sorted(_INLINE_DOLLAR_OK - _inline_seen)
check("regex anchors: every _INLINE_DOLLAR_OK entry still matches an inline call in the code",
      not _inline_dead, "matches nothing any more (delete them): %s" % [p[:44] for p in _inline_dead])

# ── A no-op UPDATE must still refresh what lives outside the checkout ─────────────────────────
# "Nothing to fetch" is not "nothing to do". The helper, db_maintenance.py and the sudoers grant
# live outside PANEL_DIR, so they can be stale or missing while the code is perfectly current —
# and this branch used to `exit 0` before reaching any of them. Two consequences, both measured:
# the remedy install.sh itself prints ("re-run this installer as root…") did nothing on a host
# whose code was current, and a host that took new code by another route (the panel's own
# self-update, or a git pull) kept an old helper and an old grant — so new verbs answered
# "unknown verb" and the game-user grant was never written, while the run reported success.
_noop_i = _inst.find('[ "${CURRENT_SHA}" = "${TARGET_SHA}" ]')
_noop_j = _inst.find("Already up to date", _noop_i) if _noop_i != -1 else -1
check("install.sh: the no-op update branch is where this gate expects it",
      _noop_i != -1 and _noop_j > _noop_i, "start=%d end=%d" % (_noop_i, _noop_j))
_noop = _inst[_noop_i:_noop_j] if (_noop_i != -1 and _noop_j > _noop_i) else ""
for _needed in ("install_root_tools", "write_sudoers_grant", "check_origin_trusted"):
    check("install.sh: a no-op update still runs %s" % _needed,
          _needed in _noop, "missing from the up-to-date branch")
# ...and it must still be gated on the origin, exactly as the real update path is: an untrusted
# origin must not be able to get a grant written for it by doing nothing.
check("install.sh: ...with the grant still gated on a trusted origin",
      '[[ "${ORIGIN_TRUSTED}" -eq 1 ]] && write_sudoers_grant' in _noop, _noop[-200:])

# ── no unit check may READ or WRITE the machine's own config.json ──────────────────────────────
# Two turned up in one audit. part06's PrefixMiddleware checks READ it, so they passed on a dev box
# and failed four ways on any host with a Tailscale mount. part03's round-trip WROTE to it — the
# live config of a running panel — restoring the text in a finally that a kill would skip, and
# leaving a stray `_roundtrip_probe` behind entirely on a machine that had no config.json to
# restore. Both are the same defect: a unit test that means different things on different machines,
# and the machines it goes wrong on are the real installs.
#
# The rule: touch config through a redirected CONFIG_FILE or a stubbed load_config, never the
# module's own path. It is enforced at RUNTIME by tests/unit_test.py, which watches every
# config entry point for the whole run. The per-file text check that stood here could not see a
# call made BEFORE a file's redirect, nor an indirect read through a panel helper, and was green
# while part01 rewrote data/config.json seven times.

# ── the deploy must ASK where the panel is, not assume it ────────────────────────────────────
# install.sh has supported two service models since 2026-07-04: a per-user install under the
# invoking user's home, and a ROOT install that runs as the dedicated 'lgsmpanel' service user out
# of ITS home. deploy.yml hardcoded the first — `cd ~/linuxgsm-panel` — so the day a host was
# converted to the hardened root model the deploy broke on every single run, 62 times over three
# days, on a `cd:` error that says nothing about why.
#
# Read as TEXT like the fuzz-workflow gate above — the shell lives inside a YAML block scalar, so
# what matters is the literal string that ends up on the host — but with the COMMENT LINES
# STRIPPED FIRST. The first version of this block did not, and failed immediately on the sentence
# two paragraphs up that quotes `cd ~/linuxgsm-panel` while explaining why it is wrong. That cuts
# both ways and the other way is worse: without stripping, a comment mentioning
# `systemctl show -p WorkingDirectory` would satisfy the positive checks below while the script
# did nothing of the kind. Lines whose first non-space character is '#' only — enough for a
# workflow file, and it never has to parse YAML to be right about this.
_deploy_raw = open(os.path.join(_root, ".github", "workflows", "deploy.yml"),
                   encoding="utf-8").read()
_deploy_wf = "\n".join(_ln for _ln in _deploy_raw.splitlines()
                        if not _ln.lstrip().startswith("#"))
check("deploy: the workflow does not hardcode the per-user panel path",
      "cd ~/linuxgsm-panel" not in _deploy_wf,
      "`cd ~/linuxgsm-panel` is back — that assumes the per-user layout and fails on every "
      "root-install host, which is the model install.sh creates when run with sudo")
check("deploy: ...it asks the unit where the panel lives instead",
      "systemctl show -p WorkingDirectory" in _deploy_wf,
      "nothing derives the install directory from the host")
check("deploy: ...and still handles a per-user install",
      "${HOME}/linuxgsm-panel" in _deploy_wf,
      "the fallback branch for a per-user install is gone, so those hosts stop deploying")
# The service user's home is 0750, so the deploy account cannot stat the checkout: every read of
# it has to go through sudo, and the git work has to run as the OWNER (root on a repo it does not
# own trips git's safe.directory). Both were found only by running it against a real host.
check("deploy: ...reads the system install through sudo",
      "sudo -n test -d" in _deploy_wf and "sudo -n stat -c %U" in _deploy_wf,
      "a plain [ -d ] / stat on the service user's home is false-y for the deploy user, and the "
      "script silently takes the wrong branch")
# ...and ROOT EXECUTES NOTHING OUT OF THAT CHECKOUT. The system branch used to refresh
# ${PD}/install.sh with `git checkout` as the service user and then run it with `sudo bash`, so on
# every green merge root ran bytes from a tree AND a .git that the account the helper boundary
# contains owns outright. Run the job's real `run:` block with ssh capturing what it sends, then run
# THAT on a shimmed "host" (sudo/systemctl/git): record what root would execute, and what the file
# held at the moment it ran.
import base64 as _base64_dp  # noqa: E402
_dp_co_at = _deploy_wf.index("uses: actions/checkout@")
_dp_co = _deploy_wf[_dp_co_at:_deploy_wf.index("- name:", _dp_co_at)]
check("deploy: the checkout fetches main's FULL history by its full name (the step's proof reads it)",
      _deploy_wf.count("uses: actions/checkout@") == 1 and "ref: refs/heads/main\n" in _dp_co
      and "fetch-depth: 0\n" in _dp_co and "sparse-checkout" not in _dp_co
      and "persist-credentials: false\n" in _dp_co, _dp_co)


def _dp_step_run(name):
    """The `run: |` block of the step whose name starts with `name`, dedented — up to the first
    line that is not part of the block scalar (the next step, or the end of the file)."""
    _i = _deploy_raw.index("      - name: " + name)
    _i = _deploy_raw.index("        run: |\n", _i) + len("        run: |\n")
    _out = []
    for _ln in _deploy_raw[_i:].splitlines():
        if _ln.strip() and not _ln.startswith(" " * 10):
            break
        _out.append(_ln[10:])
    return "\n".join(_out) + "\n"


_dp_verify_run = _dp_step_run("Verify the commit is on main")
_dp_run = _dp_step_run("Deploy via safe self-update")
# The proof runs BEFORE the tailnet is joined, so a run it refuses never holds a tailnet identity:
# checkout, verify, join, deploy — in that order — and the deploy step itself reads nothing out of
# git on the runner (every git read it needs was done, and checked, before the join).


def _dp_code(_t):
    return "\n".join(_l for _l in _t.splitlines() if not _l.lstrip().startswith("#"))


_dp_order = [_deploy_wf.find(_k) for _k in (
    "uses: actions/checkout@", "- name: Verify the commit is on main",
    "uses: tailscale/github-action@", "- name: Deploy via safe self-update")]
check("deploy: main's history is fetched and the commit verified BEFORE the tailnet is joined",
      -1 not in _dp_order and _dp_order == sorted(_dp_order)
      and all(_k in _dp_code(_dp_verify_run) for _k in ("rev-list --first-parent", "show-ref",
                                                         "cat-file blob"))
      and not any(_k in _dp_code(_dp_run) for _k in ("rev-list", "show-ref", "cat-file",
                                                      "merge-base")),
      "step order %r; the deploy step (after the join) must only use what verify handed over"
      % (_dp_order,))
# ...and the Tailscale login is an ENVIRONMENT's, not the repository's: a repository secret is
# readable by a workflow run on any branch or tag, and this login puts an SSH session on the host.
_dp_job = _deploy_wf[_deploy_wf.index("\n  deploy:\n"):_deploy_wf.index("\n    steps:\n")]
check("deploy: the deploy job runs in the `production` environment (its secrets are main-only)",
      re.search(r"^    environment: production$", _dp_job, re.M) is not None, _dp_job[-400:])
# ...and logs in with OIDC workload identity: id-token: write for THIS job only (never the whole
# workflow), the Tailscale step given an audience, and no OAuth client secret anywhere to steal.
_dp_top = _deploy_wf[:_deploy_wf.index("\njobs:\n")]
_dp_join = _deploy_wf[_deploy_wf.index("- name: Join the tailnet"):]
_dp_join = _dp_join[:_dp_join.index("\n      - name: ", 1)]
check("deploy: the Tailscale login is OIDC (job-level id-token: write, an audience, no secret)",
      re.search(r"^    permissions:\n      contents: read\n      id-token: write(?: +#[^\n]*)?$", _dp_job,
                re.M) is not None
      and "id-token" not in _dp_top
      and re.search(r"^          audience: \$\{\{ secrets\.TS_AUDIENCE \}\}$", _dp_join, re.M) is not None
      and "oauth-secret" not in _deploy_wf and "TS_OAUTH_SECRET" not in _deploy_wf,
      _dp_join)
# ...and no step runs past a refused verify. A step-level `if:` (always(), failure()) on the join or
# the deploy, or `continue-on-error:` on verify, joins the tailnet with the environment's secrets
# for a run the proof refused — and the step order checked above still reads as correct.
_dp_steps_txt = _deploy_wf[_deploy_wf.index("\n    steps:\n", _deploy_wf.index("\n  deploy:\n")):]
_dp_gates = re.findall(r"^(?: {8}| {6}- )(?:if|continue-on-error):.*$", _dp_steps_txt, re.M)
check("deploy: no step runs past a refused verify (no step-level if: or continue-on-error:)",
      not _dp_gates, repr(_dp_gates))
# The two steps are joined by the WORKFLOW: the deploy step's env names the verify step's id and
# output key, and both steps take HEAD_SHA from the event. Read that join out of the YAML — the
# harness below would otherwise wire the steps together itself, and a drifted name would never show.


def _dp_step_text(name):
    _i = _deploy_wf.index("- name: " + name)
    _j = _deploy_wf.find("\n      - name: ", _i + 1)
    return _deploy_wf[_i:_j if _j != -1 else len(_deploy_wf)]


_dp_vstep = _dp_step_text("Verify the commit is on main")
_dp_dstep = _dp_step_text("Deploy via safe self-update")
_dp_vid = re.search(r"^\s+id: (\S+)$", _dp_vstep, re.M)
_dp_ienv = re.search(r"^\s+INSTALLER: \$\{\{ steps\.([\w-]+)\.outputs\.([\w-]+) \}\}$", _dp_dstep, re.M)
_dp_out_key = _dp_ienv.group(2) if _dp_ienv else ""
check("deploy: the deploy step takes its installer from the VERIFY step's output, by that step's id",
      _dp_vid is not None and _dp_ienv is not None and _dp_ienv.group(1) == _dp_vid.group(1),
      "verify id=%r INSTALLER env=%r" % (_dp_vid and _dp_vid.group(1), _dp_ienv and _dp_ienv.group(0)))
_dp_hs = [re.findall(r"^\s+HEAD_SHA: (.*)$", _t, re.M) for _t in (_dp_vstep, _dp_dstep)]
check("deploy: ...and both steps take HEAD_SHA from the dispatch's sha input (the commit verified is the one pinned)",
      _dp_hs == [["${{ inputs.sha }}"]] * 2, repr(_dp_hs))
# ...and the verify step takes the branch NAME from the same event: the job's `if` compared it with
# 'main' IGNORING CASE, so the step compares it again, exactly. The harness below hands it over the
# way this line says; a step reading some other expression would not be what the harness tests.
_dp_hb = re.findall(r"^\s+HEAD_BRANCH: (.*)$", _dp_vstep, re.M)
check("deploy: the verify step takes HEAD_BRANCH from the run's ref name, to compare it exactly",
      _dp_hb == ["${{ github.ref_name }}"], repr(_dp_hb))
_dp_sb = _tempfile.mkdtemp(prefix="deploy-")
try:
    _dp_pd = os.path.join(_dp_sb, "lgsmpanel", "linuxgsm-panel")
    os.makedirs(_dp_pd)
    with open(os.path.join(_dp_pd, "install.sh"), "w") as _dp_f:
        _dp_f.write("#!/bin/bash\necho PANEL-OWNED-INSTALLER\n")
    _dp_log = os.path.join(_dp_sb, "log")
    # Every installer the job may ship carries root's source floor line (install.sh's
    # _ROOT_SRC_FLOOR_LINE): the verify step refuses one without it.
    def _dp_inst(name):
        return "#!/bin/bash\necho %s\n%s\n" % (name, _RS_FLOOR_LINE)

    _dp_shipped = _dp_inst("SHIPPED-INSTALLER")
    _dp_shims = (
        'LOG=%s\n' % _shlex_q(_dp_log)
        + 'systemctl() { echo %s; }\n' % _shlex_q(_dp_pd)
        + 'git() { echo "GIT $*" >> "$LOG"; }\n'
        # sudo: file plumbing runs for real (unprivileged); anything that would EXECUTE as root is
        # recorded together with the bytes it would have run.
        + 'sudo() {\n'
          '  [ "$1" = -n ] && shift\n'
          '  case "$1" in\n'
          '    test|stat|mktemp|tee|rm) "$@" ;;\n'
          '    -u) echo "AS-USER $*" >> "$LOG" ;;\n'
          '    env) shift; while [ "${1#*=}" != "$1" ]; do echo "ROOT-ENV $1" >> "$LOG"; shift; done\n'
          '         echo "ROOT-EXEC $*" >> "$LOG"\n'
          '         [ "$1" = bash ] && echo "ROOT-BYTES $(cat "$2")" >> "$LOG" ;;\n'
          '    *) echo "ROOT-EXEC $*" >> "$LOG" ;;\n'
          '  esac\n'
          '}\n')
    # The runner, laid out the way actions/checkout leaves it with `ref: refs/heads/main` and
    # fetch-depth 0: main's whole history, refs/remotes/origin/main at its tip, every tag, and the
    # working tree at that tip. The verified commit (_dp_sha) is BELOW the tip — a later push whose
    # CI has not finished — so the step has to read install.sh out of the commit, not the tree.
    #
    # Beside main, the two commits the job's `if` cannot tell from it. head_branch is a SHORT name,
    # so a pushed TAG named `main` carrying its own workflow called "CI" arrives as event 'push',
    # head_branch 'main', this repository: _dp_tagged is that commit, reached only by tags named
    # `main` and `origin/main` (the second is what a bare `origin/main` resolves to — ahead of the
    # remote-tracking branch). _dp_other is on another branch only. ssh just records the stream.
    _dp_runner = os.path.join(_dp_sb, "runner")
    _dp_genv = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
                    GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
                    GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid",
                    GITHUB_REF="refs/heads/main")   # a dispatch on main: the step checks it exactly
    # The verify step now also waits for the commit's check runs (`gh api …/check-runs`, see
    # deploy.yml). These checks are about WHICH commit is shipped, so `gh` answers with every
    # required check passed; part14 drives the waiting itself.
    _dp_ghbin = os.path.join(_dp_sb, "gh-bin")
    os.makedirs(_dp_ghbin)
    with open(os.path.join(_dp_ghbin, "gh"), "w") as _dp_f:
        _dp_f.write("#!/bin/sh\nfor n in 'checks (x)' coverage 'js coverage' 'gamedig lockfile (22)' "
                    "'Analyze (python)' 'Open code-scanning alerts' 'Secret scanning (Gitleaks)' "
                    "'Dependency vulnerabilities (pip-audit)'; do\n"
                    "  printf '{\"name\":\"%s\",\"status\":\"completed\",\"conclusion\":\"success\"}\\n'"
                    " \"$n\"\ndone\n")
    # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions -- a stand-in program in this test's temp dir
    os.chmod(os.path.join(_dp_ghbin, "gh"), 0o755)  # nosec B103 - a stand-in program in this test's temp dir
    _dp_genv["PATH"] = _dp_ghbin + os.pathsep + _dp_genv.get("PATH", "")
    _dp_genv["GITHUB_REPOSITORY"] = "o/r"     # set on every runner; the step reads it under set -u

    def _dp_git(*a):
        return _sh_sub.run(["git", "-C", _dp_runner, *a], capture_output=True, text=True,
                           env=_dp_genv).stdout.strip()

    def _dp_commit(body, msg):
        with open(os.path.join(_dp_runner, "install.sh"), "w") as _dp_f:
            _dp_f.write(body)
        _dp_git("add", "install.sh")
        _dp_git("commit", "-q", "-m", msg)
        return _dp_git("rev-parse", "HEAD")

    _sh_sub.run(["git", "init", "-q", "-b", "main", _dp_runner], capture_output=True, env=_dp_genv)
    _pad_history(_dp_runner, _dp_genv)
    # Root's source floor, in this history: _dp_floorc plays e26a644. Below it, a commit of main
    # whose installer even carries the floor's line, so only the ancestry check can refuse it; above
    # it, one whose installer predates the floor (no line), so only the line check can.
    _dp_prefloor = _dp_commit(_dp_inst("PRE-FLOOR-INSTALLER"), "main below the floor")
    _dp_floorc = _dp_commit(_dp_inst("FLOOR-INSTALLER"), "the floor")
    _dp_noline = _dp_commit("#!/bin/bash\necho NO-LINE-INSTALLER\n",
                            "after the floor, before installers enforced it")
    _dp_older = _dp_commit(_dp_inst("OLDER-INSTALLER"), "an older commit of main")
    _dp_sha = _dp_commit(_dp_shipped, "the commit whose CI passed")
    _dp_git("checkout", "-q", "--detach")
    _dp_tagged = _dp_commit(_dp_inst("TAG-ONLY-INSTALLER"), "reached by tags only")
    _dp_git("checkout", "-q", "--detach", _dp_sha)
    _dp_other = _dp_commit(_dp_inst("OTHER-BRANCH-INSTALLER"), "another branch")
    _dp_git("checkout", "-q", "main")
    # A pull request merged with a merge commit (--no-ff): E, an intermediate commit whose change
    # was reverted (F) before the merge, and G, its final state. E, F and G are ancestors of main
    # only through the merge's SECOND parent — main was never at any of them — while the merge
    # commit M is on main's own (first-parent) line.
    _dp_commit(_dp_inst("BEFORE-MERGE-INSTALLER"), "main before the merge")
    _dp_git("checkout", "-q", "-b", "side")
    _dp_side = [_dp_commit(_dp_inst("INTERMEDIATE-INSTALLER"), "E: intermediate"),
                _dp_commit(_dp_inst("BEFORE-MERGE-INSTALLER"), "F: E reverted"),
                _dp_commit(_dp_inst("MERGED-INSTALLER"), "G: the PR's final state")]
    _dp_git("checkout", "-q", "main")
    _dp_git("merge", "-q", "--no-ff", "-m", "M: merge the pull request", "side")
    _dp_merge = _dp_git("rev-parse", "HEAD")
    _dp_git("branch", "-q", "-D", "side")
    # Two commits of main that have nothing to ship: install.sh deleted, then present but empty.
    _dp_git("rm", "-q", "install.sh")
    _dp_git("commit", "-q", "-m", "main without an installer")
    _dp_noinst = _dp_git("rev-parse", "HEAD")
    _dp_empty = _dp_commit("", "main with an empty installer")
    _dp_tip = _dp_commit(_dp_inst("TIP-INSTALLER"), "main's tip, CI still running")
    _dp_git("update-ref", "refs/remotes/origin/main", _dp_tip)
    _dp_git("update-ref", "refs/remotes/origin/other", _dp_other)
    _dp_git("update-ref", "refs/tags/main", _dp_tagged)
    _dp_git("update-ref", "refs/tags/origin/main", _dp_tagged)

    _dp_floor_m = re.findall(r"^FLOOR=([0-9a-f]{40})$", _dp_verify_run, re.M)
    _dp_verify_fx = (_dp_verify_run.replace("FLOOR=%s\n" % _dp_floor_m[0], "FLOOR=%s\n" % _dp_floorc)
                     if len(_dp_floor_m) == 1 else "echo '::error::no FLOOR= line'; exit 99\n")

    # The host's known_hosts lines, as the DEPLOY_HOST_KEY repository variable holds them (made-up keys).
    _DP_HOST_KEYS = "host.invalid ssh-ed25519 AAAAexample1\nhost.invalid ecdsa-sha2-nistp256 AAAAexample2"

    def _dp_deploy(sha, stream, branch="main"):
        """Run the job's two run blocks as the runner would: verify, and — only if it passed — the
        deploy step, with the installer path verify wrote to $GITHUB_OUTPUT. ssh records the
        stream. Returns one result: the first failing step's rc, both steps' output.

        Verify runs with a TMPDIR bash cannot write, over main's 4,000-commit line (see
        _pad_history): the proof must stream that line, not store it in a here-string."""
        _rt = _tempfile.mkdtemp(dir=_dp_sb, prefix="runner-temp-")
        _gho = os.path.join(_rt, "github_output")
        open(_gho, "w").close()
        _v = _sh_sub.run(["bash", "-c", _dp_verify_fx], capture_output=True, text=True,
                         cwd=_dp_runner, env=dict(_dp_genv, HEAD_SHA=sha, HEAD_BRANCH=branch,
                                                  RUNNER_TEMP=_rt, GITHUB_OUTPUT=_gho,
                                                  TMPDIR=_NOWRITE_TMP))
        if _v.returncode != 0:
            return _v
        _handed = [_l[len(_dp_out_key) + 1:] for _l in open(_gho).read().splitlines()
                   if _dp_out_key and _l.startswith(_dp_out_key + "=")]
        _d = _sh_sub.run(["bash", "-c", 'ssh() { cat > %s; }\n' % _shlex_q(stream) + _dp_run],
                         capture_output=True, text=True, cwd=_dp_runner,
                         env=dict(_dp_genv, DEPLOY_HOST="host.invalid", DEPLOY_USER="ubuntu",
                                  HEAD_SHA=sha, INSTALLER=_handed[-1] if _handed else "",
                                  RUNNER_TEMP=_rt, DEPLOY_HOST_KEY=_DP_HOST_KEYS))
        return _sh_sub.CompletedProcess(_d.args, _d.returncode, _v.stdout + _d.stdout,
                                        _v.stderr + _d.stderr)

    def _dp_payload(stream):
        """(installer bytes, pinned ref) the runner sent, or (None, None) if it sent nothing."""
        if not os.path.exists(stream):
            return None, None
        _b64 = _pin = None
        for _ln in open(stream).read().splitlines():
            if _ln.startswith("INSTALLER_B64="):
                _b64 = _ln[len("INSTALLER_B64="):]
            elif _ln.startswith("PANEL_UPDATE_REF="):
                _pin = _ln[len("PANEL_UPDATE_REF="):]
        return (_base64_dp.b64decode(_b64).decode() if _b64 else None), _pin

    _dp_tmp_ok, _dp_tmp_why = _needs_tmpfile(_dp_runner, "refs/remotes/origin/main", _dp_genv)
    check("deploy: (premise) the runner's main is a line a here-string cannot hold under the "
          "harness's TMPDIR", _dp_tmp_ok, _dp_tmp_why)
    _dp_stream = os.path.join(_dp_sb, "stream")
    _dp_rr = _dp_deploy(_dp_sha, _dp_stream)
    _dp_sent = open(_dp_stream).read() if os.path.exists(_dp_stream) else ""
    _dp_r = _sh_sub.run(["bash", "-c", _dp_shims + _dp_sent], capture_output=True, text=True,
                        cwd=_dp_sb, env=dict(os.environ, HOME=_dp_sb))
    _dp_got = open(_dp_log).read() if os.path.exists(_dp_log) else ""
    _dp_exec = [ln for ln in _dp_got.splitlines() if ln.startswith("ROOT-EXEC ")]
    check("deploy: the system branch is taken for a unit-reported checkout (positive control)",
          "System install at %s" % _dp_pd in _dp_r.stdout and _dp_exec,
          "runner rc=%s err=%r; host rc=%s out=%r err=%r log=%r" % (
              _dp_rr.returncode, _dp_rr.stderr[-200:], _dp_r.returncode, _dp_r.stdout[-200:],
              _dp_r.stderr[-300:], _dp_got[-300:]))
    check("deploy: ...and root executes nothing from the service user's checkout",
          _dp_exec and not any(_dp_pd in ln for ln in _dp_exec)
          and "PANEL-OWNED-INSTALLER" not in _dp_got,
          _dp_got[-400:])
    check("deploy: ...it runs the installer the job shipped, byte for byte",
          "ROOT-BYTES " + _dp_shipped.strip() in _dp_got,
          _dp_got[-400:])
    check("deploy: ...and nothing touches that checkout's git on root's behalf",
          "GIT " not in _dp_got and "AS-USER" not in _dp_got, _dp_got[-400:])
    # ...pinned to the commit whose installer it shipped. Left to reset to origin/main's tip, this
    # commit's installer installed a newer push's code, and that push's own deploy then found the
    # host current and never ran its update steps.
    check("deploy: ...and pins the code to the commit whose installer it shipped",
          "ROOT-ENV PANEL_UPDATE_REF=%s" % _dp_sha in _dp_got.splitlines(), _dp_got[-400:])
    # The id is spliced into the remote script, so anything but a commit id stops the job there.
    _dp_git("update-ref", "refs/tags/p;echo${IFS}INJECTED", _dp_sha)
    _dp_shape = {}
    for _dp_i, _dp_v in enumerate((_dp_sha[:39] + "\ntouch /tmp/x", _dp_sha[:39], "HEAD",
                                   "p;echo${IFS}INJECTED")):
        _dp_bad = os.path.join(_dp_sb, "stream-bad-%d" % _dp_i)
        _dp_rb = _dp_deploy(_dp_v, _dp_bad)
        _dp_shape[_dp_v] = (_dp_rb.returncode != 0 and not os.path.exists(_dp_bad)
                            and "is not a commit id" in _dp_rb.stdout)
    check("deploy: ...and refuses a head_sha that is not a commit id, sending nothing",
          all(_dp_shape.values()), repr(_dp_shape))
    # The job's `if` compares head_branch with 'main' IGNORING CASE (GitHub's expressions do), so a
    # branch `Main` or a tag `MAIN` passes it. The step compares the name exactly. The commit here
    # IS on main — the verified one — so nothing but that comparison can refuse these runs.
    _dp_case = {}
    for _dp_i, _dp_b in enumerate(("Main", "MAIN", "mAIN", "")):
        _dp_out = os.path.join(_dp_sb, "stream-branch-%d" % _dp_i)
        _dp_x = _dp_deploy(_dp_sha, _dp_out, branch=_dp_b)
        _dp_case[_dp_b] = (_dp_x.returncode != 0 and not os.path.exists(_dp_out)
                           and "::error::head_branch '%s' is not exactly main" % _dp_b
                           in _dp_x.stdout)
    check("deploy: a head_branch that is main only ignoring case (Main, MAIN) is refused, nothing "
          "sent", all(_dp_case.values()), repr(_dp_case))

    # WHICH commit, not just whether one. The job's `if` admits a pushed TAG named `main`, so the
    # step must prove head_sha is on main's history — and read that history by its FULL name:
    # this runner holds a tag `origin/main`, and a bare `origin/main` is that tag (the fixture
    # asserts as much, so these checks cannot pass on a runner where nothing is shadowed).
    _dp_shadowed = _dp_git("rev-parse", "origin/main") == _dp_tagged
    _dp_refusals = {}
    for _dp_what, _dp_bad_sha in (("tag", _dp_tagged), ("other", _dp_other),
                                  ("absent", ("0123456789abcdef" * 3)[:40])):
        _dp_out = os.path.join(_dp_sb, "stream-" + _dp_what)
        _dp_x = _dp_deploy(_dp_bad_sha, _dp_out)
        _dp_refusals[_dp_what] = (
            _dp_x.returncode != 0 and not os.path.exists(_dp_out)
            and "is not on this repository's main" in _dp_x.stdout,
            "rc=%s sent=%s out=%r err=%r" % (_dp_x.returncode, os.path.exists(_dp_out),
                                             _dp_x.stdout[-200:], _dp_x.stderr[-200:]))
    check("deploy: a head_sha only tags named main / origin/main reach is refused, nothing sent",
          _dp_shadowed and _dp_refusals["tag"][0],
          "fixture shadowed=%s; %s" % (_dp_shadowed, _dp_refusals["tag"][1]))
    check("deploy: ...and so is one that only another branch holds",
          _dp_refusals["other"][0], _dp_refusals["other"][1])
    check("deploy: ...and one the checkout does not have at all",
          _dp_refusals["absent"][0], _dp_refusals["absent"][1])
    # The positive half, with the tag still there: main's TIP is deployed (a bare `origin/main`
    # would have been the tag, and the tip is not its ancestor), and so is an OLDER commit of main
    # (a CI run that finished late, or was re-run) — each with its own installer and its own pin.
    _dp_deploy(_dp_tip, os.path.join(_dp_sb, "stream-tip"))
    _dp_tip_inst, _dp_tip_pin = _dp_payload(os.path.join(_dp_sb, "stream-tip"))
    check("deploy: main's TIP ships although a tag named origin/main points elsewhere "
          "(the step reads refs/remotes/origin/main)",
          _dp_shadowed and _dp_tip_inst == _dp_inst("TIP-INSTALLER")
          and _dp_tip_pin == _dp_tip, "installer=%r pin=%r" % (_dp_tip_inst, _dp_tip_pin))
    _dp_deploy(_dp_older, os.path.join(_dp_sb, "stream-older"))
    _dp_old_inst, _dp_old_pin = _dp_payload(os.path.join(_dp_sb, "stream-older"))
    check("deploy: ...and so does an older commit of main, with that commit's own installer",
          _dp_old_inst == _dp_inst("OLDER-INSTALLER") and _dp_old_pin == _dp_older,
          "installer=%r pin=%r" % (_dp_old_inst, _dp_old_pin))
    # FIRST-PARENT, not ancestry. A tag `main` on E — an intermediate commit of a merged pull
    # request, reverted before the merge — passes the job's `if`, and E IS an ancestor of main. It
    # was never main's tip, so it must not ship; nor F or G. The merge commit itself does.
    _dp_fp_premise = all(_sh_sub.run(["git", "-C", _dp_runner, "merge-base", "--is-ancestor", _c,
                                      "refs/remotes/origin/main"], env=_dp_genv).returncode == 0
                         for _c in _dp_side)
    _dp_fp = {}
    for _dp_i, _dp_c in enumerate(_dp_side):
        _dp_out = os.path.join(_dp_sb, "stream-side-%d" % _dp_i)
        _dp_x = _dp_deploy(_dp_c, _dp_out)
        _dp_fp[_dp_c[:7]] = (_dp_x.returncode != 0 and not os.path.exists(_dp_out)
                             and "is not on this repository's main" in _dp_x.stdout)
    check("deploy: a commit main reaches only through a merge (a PR's intermediate commit) is "
          "refused, nothing sent",
          _dp_fp_premise and all(_dp_fp.values()),
          "ancestors of main=%s; refused=%r" % (_dp_fp_premise, _dp_fp))
    _dp_deploy(_dp_merge, os.path.join(_dp_sb, "stream-merge"))
    _dp_m_inst, _dp_m_pin = _dp_payload(os.path.join(_dp_sb, "stream-merge"))
    check("deploy: ...while the merge commit ships, with its own installer (positive control)",
          _dp_m_inst == _dp_inst("MERGED-INSTALLER") and _dp_m_pin == _dp_merge,
          "installer=%r pin=%r" % (_dp_m_inst, _dp_m_pin))
    # A commit of main with nothing to ship is refused in words, not by a bare git fatal — and an
    # EMPTY installer too: sent, it runs as nothing on the host and the job goes green.
    _dp_none = {}
    for _dp_what, _dp_c in (("no install.sh", _dp_noinst), ("empty install.sh", _dp_empty)):
        _dp_out = os.path.join(_dp_sb, "stream-" + _dp_what.replace(" ", "-"))
        _dp_x = _dp_deploy(_dp_c, _dp_out)
        _dp_none[_dp_what] = (
            _dp_x.returncode != 0 and not os.path.exists(_dp_out)
            and "::error::%s has no install.sh to ship" % _dp_c in _dp_x.stdout,
            "rc=%s sent=%s out=%r err=%r" % (_dp_x.returncode, os.path.exists(_dp_out),
                                             _dp_x.stdout[-200:], _dp_x.stderr[-200:]))
    check("deploy: a commit of main with no install.sh is refused with an ::error::, nothing sent",
          _dp_none["no install.sh"][0], _dp_none["no install.sh"][1])
    check("deploy: ...and so is one whose install.sh is empty",
          _dp_none["empty install.sh"][0], _dp_none["empty install.sh"][1])
    # ROOT'S SOURCE FLOOR. A re-run of an old CI run deploys that commit, and its installer runs as
    # root on a system install. The step holds the same floor install.sh does (e26a644), and ships
    # only an installer that enforces it — one after e26a644 but from before the floor existed
    # would, root-owned, let the panel take root back below it.
    _dp_seed_inst = re.findall(r'^ROOT_SRC_FLOOR_SEED="([0-9a-f]{40})"$', _inst, re.M)
    check("deploy: the verify step's floor is install.sh's (e26a644), and it checks install.sh's "
          "floor line",
          len(_dp_floor_m) == 1 and _dp_floor_m == _dp_seed_inst
          and "grep -qxF '%s' \"${INSTALLER}\"" % _RS_FLOOR_LINE in _dp_code(_dp_verify_run),
          "deploy FLOOR=%r, install.sh seed=%r" % (_dp_floor_m, _dp_seed_inst))
    _dp_fl = {}
    for _dp_what, _dp_c, _dp_msg in (
            ("below", _dp_prefloor, "::error::head_sha %s predates %s" % (_dp_prefloor, _dp_floorc)),
            ("no line", _dp_noline, "::error::%s's install.sh predates root's source floor"
             % _dp_noline)):
        _dp_out = os.path.join(_dp_sb, "stream-floor-" + _dp_what.replace(" ", "-"))
        _dp_x = _dp_deploy(_dp_c, _dp_out)
        _dp_fl[_dp_what] = (_dp_x.returncode != 0 and not os.path.exists(_dp_out)
                            and _dp_msg in _dp_x.stdout,
                            "rc=%s sent=%s out=%r" % (_dp_x.returncode, os.path.exists(_dp_out),
                                                      _dp_x.stdout[-300:]))
    check("deploy: a commit of main below root's source floor is refused, nothing sent",
          _dp_fl["below"][0], _dp_fl["below"][1])
    check("deploy: ...and so is one above it whose installer does not enforce the floor",
          _dp_fl["no line"][0], _dp_fl["no line"][1])
    _dp_deploy(_dp_floorc, os.path.join(_dp_sb, "stream-floor-at"))
    _dp_f_inst, _dp_f_pin = _dp_payload(os.path.join(_dp_sb, "stream-floor-at"))
    check("deploy: ...while the floor commit itself ships (positive control)",
          _dp_f_inst == _dp_inst("FLOOR-INSTALLER") and _dp_f_pin == _dp_floorc,
          "installer=%r pin=%r" % (_dp_f_inst, _dp_f_pin))
    # The deploy step's own guard. A handoff that arrives empty must stop the job: sent, an empty
    # INSTALLER_B64 is written out and run as nothing on the host, and the job goes green.
    _dp_out = os.path.join(_dp_sb, "stream-nohandoff")
    _dp_x = _sh_sub.run(["bash", "-c", 'ssh() { cat > %s; }\n' % _shlex_q(_dp_out) + _dp_run],
                        capture_output=True, text=True, cwd=_dp_runner,
                        env=dict(_dp_genv, DEPLOY_HOST="host.invalid", DEPLOY_USER="ubuntu",
                                 HEAD_SHA=_dp_sha, INSTALLER=""))
    check("deploy: the deploy step refuses an empty handoff from verify, sending nothing",
          _dp_x.returncode != 0 and not os.path.exists(_dp_out)
          and "handed over no installer" in _dp_x.stdout,
          "rc=%s sent=%s out=%r" % (_dp_x.returncode, os.path.exists(_dp_out), _dp_x.stdout[-200:]))
    # The host key is pinned, not trusted on first sight: ssh reads only the DEPLOY_HOST_KEY lines
    # (an owner-only file in the job's temp dir) and refuses a host whose key is not among them.

    def _dp_keyrun(key):
        """Run the deploy step with `key` as DEPLOY_HOST_KEY: (result, ssh's argv or None, sent?, (known_hosts, mode))."""
        _rt = _tempfile.mkdtemp(dir=_dp_sb, prefix="runner-temp-")
        _inst = os.path.join(_rt, "verified-install.sh")
        with open(_inst, "w") as _f:
            _f.write("#!/bin/bash\n")
        _args, _out, _kh = (os.path.join(_rt, _n) for _n in ("ssh-args", "stream", "deploy_known_hosts"))
        _p = _sh_sub.run(["bash", "-c", 'ssh() { printf "%%s\\n" "$@" > %s; cat > %s; }\n' % (
            _shlex_q(_args), _shlex_q(_out)) + _dp_run], capture_output=True, text=True, cwd=_dp_runner,
            env=dict(_dp_genv, DEPLOY_HOST="host.invalid", DEPLOY_USER="ubuntu", HEAD_SHA=_dp_sha,
                     INSTALLER=_inst, RUNNER_TEMP=_rt, DEPLOY_HOST_KEY=key))
        _argv = open(_args).read().splitlines() if os.path.exists(_args) else None
        _khs = (open(_kh).read(), os.stat(_kh).st_mode & 0o777) if os.path.exists(_kh) else None
        return _p, _argv, os.path.exists(_out), _khs

    _dp_k_ok = _dp_keyrun(_DP_HOST_KEYS)
    check("deploy: ssh checks the host's key against the DEPLOY_HOST_KEY lines alone, written owner-only, "
          "and trusts no key on first sight",
          _dp_k_ok[0].returncode == 0 and _dp_k_ok[2] and _dp_k_ok[1] is not None
          and "StrictHostKeyChecking=yes" in _dp_k_ok[1] and "GlobalKnownHostsFile=/dev/null" in _dp_k_ok[1]
          and not any("accept-new" in _a or _a == "StrictHostKeyChecking=no" for _a in _dp_k_ok[1])
          and any(_a.startswith("UserKnownHostsFile=") and _a.endswith("/deploy_known_hosts") for _a in _dp_k_ok[1])
          and _dp_k_ok[3] == (_DP_HOST_KEYS + "\n", 0o600),
          "rc=%s argv=%r sent=%s known_hosts=%r err=%r" % (_dp_k_ok[0].returncode, _dp_k_ok[1], _dp_k_ok[2],
                                                          _dp_k_ok[3], _dp_k_ok[0].stderr[-200:]))
    _dp_k_none = {_k: _dp_keyrun(_v) for _k, _v in (("unset", ""), ("not a key", "# no keys here"))}
    check("deploy: ...and with no host key lines set it stops before connecting, sending nothing",
          all(_r[0].returncode != 0 and _r[1] is None and not _r[2]
              and "Set repo variable DEPLOY_HOST_KEY" in _r[0].stdout for _r in _dp_k_none.values()),
          repr({_k: (_r[0].returncode, _r[1], _r[2], _r[0].stdout[-160:]) for _k, _r in _dp_k_none.items()}))
    # The PER-USER branch too. It took install.sh from origin/main and ran it unpinned, so the
    # deploy of a verified commit installed whatever main's tip was by then — a later push whose CI
    # had not finished, or had failed. Same stream, a host whose unit reports nothing and whose
    # deploy account has ~/linuxgsm-panel: record what install.sh ran with, and which bytes.
    _dp_home = os.path.join(_dp_sb, "peruser")
    os.makedirs(os.path.join(_dp_home, "linuxgsm-panel"))
    with open(os.path.join(_dp_home, "linuxgsm-panel", "install.sh"), "w") as _dp_f:
        _dp_f.write("#!/bin/bash\necho HOST-OWN-INSTALLER\n")
    _dp_ulog = os.path.join(_dp_sb, "ulog")
    _dp_ushims = ('LOG=%s\n' % _shlex_q(_dp_ulog)
                  + 'systemctl() { :; }\n'
                  + 'git() { echo "GIT $*" >> "$LOG"; }\n'
                  + 'sudo() { echo "SUDO $*" >> "$LOG"; return 1; }\n'
                  # `env`, an external command, sees only what install.sh would: the EXPORTED
                  # environment. The remote script's own PANEL_UPDATE_REF is a plain shell
                  # variable, so only a prefix assignment on the call reaches the installer.
                  + 'bash() { env | sed -n "s/^PANEL_UPDATE_REF=/USER-ENV PANEL_UPDATE_REF=/p"'
                  + ' >> "$LOG"; echo "USER-BYTES $(cat "$1")" >> "$LOG"; }\n')
    _dp_ur = _sh_sub.run(["/bin/bash", "-c", _dp_ushims + _dp_sent], capture_output=True, text=True,
                         cwd=_dp_sb, env=dict(os.environ, HOME=_dp_home))
    _dp_ugot = open(_dp_ulog).read() if os.path.exists(_dp_ulog) else ""
    check("deploy: the per-user branch runs the shipped installer, pinned to the verified commit",
          "Per-user install at" in _dp_ur.stdout
          and "USER-ENV PANEL_UPDATE_REF=%s" % _dp_sha in _dp_ugot.splitlines()
          and "USER-BYTES " + _dp_shipped.strip() in _dp_ugot
          and "origin/main" not in _dp_ugot,
          "rc=%s out=%r err=%r log=%r" % (_dp_ur.returncode, _dp_ur.stdout[-200:],
                                         _dp_ur.stderr[-200:], _dp_ugot[-300:]))
    # A full ref name is still only a name to git's lookup. With refs/remotes/origin/main missing,
    # `refs/remotes/origin/main` resolves as refs/tags/refs/remotes/origin/main — here, a tag on
    # the tag-only commit, whose own first-parent line contains it. The step must say the ref is
    # missing, and send nothing. (Last in this block: it removes the runner's tracking ref.)
    _dp_git("update-ref", "-d", "refs/remotes/origin/main")
    _dp_git("update-ref", "refs/tags/refs/remotes/origin/main", _dp_tagged)
    _dp_fell = _dp_git("rev-parse", "refs/remotes/origin/main") == _dp_tagged
    _dp_out = os.path.join(_dp_sb, "stream-noref")
    _dp_x = _dp_deploy(_dp_tagged, _dp_out)
    check("deploy: with no refs/remotes/origin/main, the step says so, and a tag of that name does "
          "not stand in for it",
          _dp_fell and _dp_x.returncode != 0 and not os.path.exists(_dp_out)
          and "The checkout has no refs/remotes/origin/main" in _dp_x.stdout,
          "fixture fell through to the tag=%s; rc=%s sent=%s out=%r" % (
              _dp_fell, _dp_x.returncode, os.path.exists(_dp_out), _dp_x.stdout[-200:]))
finally:
    _shutil.rmtree(_dp_sb, ignore_errors=True)

# install.sh honours that pin only as an UPDATE: a pinned commit the checkout already contains
# leaves it where it is. Deploy runs do not finish in push order — a re-run of an old commit's CI
# deploys it last — and resetting to the pin would take the host backwards. Run the real
# resolve_update_target against a real clone.
_ru_names = ("_gitc", "_ref_exists", "_fetch_branch", "_fetch_branch_history",
             "_on_first_parent_line", "_choose_update_target", "resolve_update_target",
             "update_noop_line")
# The release-signature gate is a stand-in that passes here: these checks are about which commit
# the update chooses, and part142 drives the gate itself.
_RU_UNSIGNED_OK = "_fetch_release_signatures() { :; }\n_hold_unless_signed() { :; }\n"
_ru_fn = ('warn() { echo "WARN $*" >&2; }\n' + "".join(_inst_shfn(_n) for _n in _ru_names)
          + _RU_UNSIGNED_OK)
_ru_sb = _tempfile.mkdtemp(prefix="updref-")
try:
    _ru_up, _ru_co = os.path.join(_ru_sb, "up"), os.path.join(_ru_sb, "co")

    def _ru_git(*a):
        # Without the developer's global or system git config, as _rs_git (review 1017c lead).
        return _sh_sub.run(["git", *a], capture_output=True, text=True, env=dict(
            os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")).stdout.strip()

    _ru_git("init", "-q", "-b", "main", _ru_up)
    _ru_c = []
    for _n in ("A", "B", "C"):
        _ru_git("-C", _ru_up, "-c", "user.email=t@example.invalid", "-c", "user.name=t",
                "-c", "commit.gpgsign=false", "commit", "-q", "--allow-empty", "-m", _n)
        _ru_c.append(_ru_git("-C", _ru_up, "rev-parse", "HEAD"))
    _ru_git("clone", "-q", _ru_up, _ru_co)

    def _ru_target(head, ref):
        _ru_git("-C", _ru_co, "reset", "-q", "--hard", head)
        r = _sh_sub.run(["bash", "-c", "SRC=''\nPANEL_DIR=%s\nDEFAULT_BRANCH=main\n%s"
                         "resolve_update_target\necho \"TARGET=${TARGET_SHA}\""
                         % (_shlex_q(_ru_co), _ru_fn)],
                        capture_output=True, text=True,
                        env=dict(os.environ, PANEL_UPDATE_REF=ref))
        return r.stdout.strip().rpartition("TARGET=")[2] or r.stderr[-200:]

    _ru_a, _ru_b, _ru_cc = _ru_c
    check("install.sh: a pinned update ref ahead of the checkout is the target (positive control)",
          _ru_target(_ru_a, _ru_b) == _ru_b, _ru_target(_ru_a, _ru_b))
    check("install.sh: ...with no pin, the target is the branch tip (positive control)",
          _ru_target(_ru_a, "") == _ru_cc, _ru_target(_ru_a, ""))
    check("install.sh: a pinned ref the checkout already contains never moves it backwards",
          _ru_target(_ru_cc, _ru_a) == _ru_cc, _ru_target(_ru_cc, _ru_a))
    # ...but a checkout carrying a commit upstream does not have is still reset to the pin, as it
    # was before: "never backwards" is about newer UPSTREAM commits only.
    _ru_git("-C", _ru_co, "reset", "-q", "--hard", _ru_cc)
    _ru_git("-C", _ru_co, "-c", "user.email=t@example.invalid", "-c", "user.name=t",
            "-c", "commit.gpgsign=false", "commit", "-q", "--allow-empty", "-m", "local")
    _ru_local = _ru_git("-C", _ru_co, "rev-parse", "HEAD")
    check("install.sh: ...while a local commit on top is still reset to the pin",
          _ru_target(_ru_local, _ru_a) == _ru_a, _ru_target(_ru_local, _ru_a))
finally:
    _shutil.rmtree(_ru_sb, ignore_errors=True)

# ── a TAG named like the branch must not stand in for it ─────────────────────────────────────
# git resolves a bare `origin/main` as refs/tags/origin/main BEFORE refs/remotes/origin/main
# (gitrevisions), and a fetch SOURCE `main` as the remote's tag `main` before its branch. The
# installer's clone (--no-single-branch) and its fetches bring tags along, so one tag pushed under
# the name `origin/main` reset every installation's checkout, at its next update, to a commit that
# was never on main — and the panel's update card, branch list and verified target all read the
# same tag. Both sides are driven for real here: install.sh's own fetch_code and
# resolve_update_target, and the panel's own git calls, against a real upstream and clone.
#
# The fixture. Upstream main is A-B-C, and dev is A-D1-D2. X is a commit on NO branch, and the
# tags `main`, `origin/main`, `dev` and `origin/dev` all point at it. Each clone already holds
# those tags (a clone fetches them), last fetched main at B and dev at D1 — so the update has a
# newer tip to fetch, and a fetch that grabbed the TAG instead would leave the branch behind —
# and is checked out at A.
_tsh_sb = _tempfile.mkdtemp(prefix="tagshadow-")
_tsh_env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
                GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
                GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")
try:
    _tsh_up = os.path.join(_tsh_sb, "up")

    def _tsh_git(*a):
        return _sh_sub.run(["git", *a], capture_output=True, text=True, env=_tsh_env).stdout.strip()

    def _tsh_commit(files, msg):
        for _tsh_p, _tsh_body in files.items():
            with open(os.path.join(_tsh_up, _tsh_p), "w") as _tsh_f:
                _tsh_f.write(_tsh_body)
            _tsh_git("-C", _tsh_up, "add", _tsh_p)
        _tsh_git("-C", _tsh_up, "commit", "-q", "-m", msg)
        return _tsh_git("-C", _tsh_up, "rev-parse", "HEAD")

    _tsh_git("init", "-q", "-b", "main", _tsh_up)
    _tsh_a = _tsh_commit({"VERSION": "1.0.0\n", "app.py": "a = 1\n"}, "A base")
    _tsh_b = _tsh_commit({"VERSION": "1.1.0\n", "app.py": "a = 2\n"}, "B on main")
    _tsh_c = _tsh_commit({"VERSION": "1.2.0\n", "app.py": "a = 3\n"}, "C main tip")
    _tsh_git("-C", _tsh_up, "checkout", "-q", "--detach", _tsh_b)
    _tsh_x = _tsh_commit({"VERSION": "6.6.6\n", "app.py": "x = 1\n"}, "X on no branch")
    _tsh_git("-C", _tsh_up, "checkout", "-q", "-b", "dev", _tsh_a)
    _tsh_d1 = _tsh_commit({"VERSION": "2.0.1\n", "app.py": "d = 1\n"}, "D1 on dev")
    _tsh_d2 = _tsh_commit({"VERSION": "2.0.2\n", "app.py": "d = 2\n"}, "D2 dev tip")
    _tsh_git("-C", _tsh_up, "branch", "-q", "feature/dev3", _tsh_a)
    _tsh_git("-C", _tsh_up, "branch", "-q", "nest/refs/heads/dev3", _tsh_a)
    _tsh_git("-C", _tsh_up, "checkout", "-q", "main")
    for _tsh_t in ("main", "origin/main", "dev", "origin/dev"):
        _tsh_git("-C", _tsh_up, "update-ref", "refs/tags/" + _tsh_t, _tsh_x)

    def _tsh_clone(name):
        co = os.path.join(_tsh_sb, name)
        _tsh_git("clone", "-q", _tsh_up, co)
        _tsh_git("-C", co, "update-ref", "refs/remotes/origin/main", _tsh_b)
        _tsh_git("-C", co, "update-ref", "refs/remotes/origin/dev", _tsh_d1)
        _tsh_git("-C", co, "reset", "-q", "--hard", _tsh_a)
        return co

    def _tsh_shadowed(co):
        """The fixture really is ambiguous in this clone: a bare `origin/main` names X."""
        return _tsh_git("-C", co, "rev-parse", "origin/main") == _tsh_x

    def _tsh_has(co, ref):
        return _sh_sub.run(["git", "-C", co, "rev-parse", "--verify", "--quiet", ref],
                           capture_output=True, text=True, env=_tsh_env).returncode == 0

    # install.sh: resolve_update_target (read-only: which commit an update would move TO).
    def _tsh_resolve(co, pin):
        r = _sh_sub.run(["bash", "-c", "set -euo pipefail\nSRC=''\nPANEL_DIR=%s\nDEFAULT_BRANCH=main\n"
                         "%sresolve_update_target\necho \"TARGET=${TARGET_SHA}\""
                         % (_shlex_q(co), _ru_fn)],
                        capture_output=True, text=True, env=dict(_tsh_env, PANEL_UPDATE_REF=pin))
        return (r.stdout.strip().rpartition("TARGET=")[2]
                or "rc=%s %s" % (r.returncode, r.stderr[-200:]))

    _tsh_co = _tsh_clone("ru-tip")
    _tsh_pre = _tsh_shadowed(_tsh_co)
    _tsh_got = _tsh_resolve(_tsh_co, "")
    check("install.sh: the update target is main's fetched tip, not a tag named origin/main",
          _tsh_pre and _tsh_got == _tsh_c,
          "fixture shadowed=%s; target %s, want C %s (X %s, B %s)" % (
              _tsh_pre, _tsh_got, _tsh_c, _tsh_x, _tsh_b))
    check("install.sh: ...its fetch moved the BRANCH, not a tag named main",
          _tsh_git("-C", _tsh_co, "rev-parse", "refs/remotes/origin/main") == _tsh_c,
          "refs/remotes/origin/main is %s, want C %s" % (
              _tsh_git("-C", _tsh_co, "rev-parse", "refs/remotes/origin/main"), _tsh_c))
    _tsh_co = _tsh_clone("ru-pin")
    _tsh_got = _tsh_resolve(_tsh_co, _tsh_b)
    check("install.sh: ...a pin on main is still the target, tags or not (positive control)",
          _tsh_got == _tsh_b, "target %s, want B %s" % (_tsh_got, _tsh_b))
    _tsh_co = _tsh_clone("ru-pinx")
    _tsh_pre = _tsh_shadowed(_tsh_co)
    _tsh_got = _tsh_resolve(_tsh_co, _tsh_x)
    # Not verified, so not the target — and not replaced by main's tip (C) either: the checkout,
    # at A on main, stays where it is.
    check("install.sh: ...but a pin only the tag origin/main reaches is not: the checkout stays put",
          _tsh_pre and _tsh_got == _tsh_a,
          "fixture shadowed=%s; target %s, want HEAD A %s (X %s, tip C %s)" % (
              _tsh_pre, _tsh_got, _tsh_a, _tsh_x, _tsh_c))
    _tsh_co = _tsh_clone("ru-back")
    _tsh_git("-C", _tsh_co, "reset", "-q", "--hard", _tsh_c)
    _tsh_pre = _tsh_shadowed(_tsh_co)
    _tsh_got = _tsh_resolve(_tsh_co, _tsh_b)
    check("install.sh: ...and 'never backwards' reads the branch too, not the tag",
          _tsh_pre and _tsh_got == _tsh_c, "fixture shadowed=%s; target %s, want C %s (B %s)" % (
              _tsh_pre, _tsh_got, _tsh_c, _tsh_b))

    # install.sh: fetch_code — the step that actually RESETS the checkout.
    _tsh_fc = _inst[_inst.index("fetch_code() {"):
                    _inst.index("\n}\n", _inst.index("fetch_code() {")) + 3]

    def _tsh_fetch_code(co, pin):
        r = _sh_sub.run(["bash", "-c", "set -euo pipefail\ndie() { echo \"DIE $*\" >&2; exit 1; }\n"
                         "SRC=''\nPANEL_DIR=%s\nDEFAULT_BRANCH=main\n%s%sfetch_code\n"
                         % (_shlex_q(co), _ru_fn, _tsh_fc)],
                        capture_output=True, text=True, env=dict(_tsh_env, PANEL_UPDATE_REF=pin))
        return (_tsh_git("-C", co, "rev-parse", "HEAD"),
                "rc=%s err=%r" % (r.returncode, r.stderr[-200:]))

    _tsh_co = _tsh_clone("fc-tip")
    _tsh_pre = _tsh_shadowed(_tsh_co)
    _tsh_head, _tsh_why = _tsh_fetch_code(_tsh_co, "")
    check("install.sh: fetch_code resets to main's tip, not to a tag named origin/main",
          _tsh_pre and _tsh_head == _tsh_c, "fixture shadowed=%s; HEAD %s, want C %s (X %s) %s" % (
              _tsh_pre, _tsh_head, _tsh_c, _tsh_x, _tsh_why))
    _tsh_co = _tsh_clone("fc-pin")
    _tsh_head, _tsh_why = _tsh_fetch_code(_tsh_co, _tsh_b)
    check("install.sh: ...fetch_code resets to a pin on main (positive control)",
          _tsh_head == _tsh_b, "HEAD %s, want B %s %s" % (_tsh_head, _tsh_b, _tsh_why))
    _tsh_co = _tsh_clone("fc-pinx")
    _tsh_pre = _tsh_shadowed(_tsh_co)
    _tsh_head, _tsh_why = _tsh_fetch_code(_tsh_co, _tsh_x)
    check("install.sh: ...but never to a pin only the tag origin/main reaches (nor to the tip)",
          _tsh_pre and _tsh_head == _tsh_a,
          "fixture shadowed=%s; HEAD %s, want A %s (X %s, tip C %s) %s" % (
              _tsh_pre, _tsh_head, _tsh_a, _tsh_x, _tsh_c, _tsh_why))

    # ...and fetch_code keeps the "never backwards" decision resolve_update_target makes. It worked
    # out a target of its own, without that rule: a checkout already at C handed an older verified
    # pin B stayed put when the update was a no-op, but was reset BACK to B whenever the run took
    # the full update path anyway (a stale venv sends a current checkout there).
    _tsh_co = _tsh_clone("fc-back")
    _tsh_git("-C", _tsh_co, "reset", "-q", "--hard", _tsh_c)
    _tsh_head, _tsh_why = _tsh_fetch_code(_tsh_co, _tsh_b)
    check("install.sh: fetch_code never moves a checkout backwards to an older pin either",
          _tsh_head == _tsh_c, "HEAD %s, want C %s (pin B %s) %s" % (
              _tsh_head, _tsh_c, _tsh_b, _tsh_why))

    # A full name is still only a NAME to git's lookup: with refs/remotes/origin/main missing, git
    # goes on to refs/tags/refs/remotes/origin/main. The fetch is made a no-op here (so nothing puts
    # the ref back), the ref deleted and a tag of that name aimed at X: the update must stop, and
    # say why, not take the tag's word for the branch.
    _tsh_nofetch = ("eval \"$(declare -f _gitc | sed '1s/^_gitc/_gitc_real/')\"\n"
                    "_gitc() { case \"$1\" in fetch) return 0 ;; esac; _gitc_real \"$@\"; }\n")

    def _tsh_noref(name):
        co = _tsh_clone(name)
        _tsh_git("-C", co, "update-ref", "-d", "refs/remotes/origin/main")
        _tsh_git("-C", co, "update-ref", "refs/tags/refs/remotes/origin/main", _tsh_x)
        return co, _tsh_git("-C", co, "rev-parse", "refs/remotes/origin/main") == _tsh_x

    _tsh_co, _tsh_pre = _tsh_noref("noref-ru")
    _tsh_r = _sh_sub.run(
        ["bash", "-c", "set -euo pipefail\nSRC=''\nPANEL_DIR=%s\nDEFAULT_BRANCH=main\n%s%s"
         "if resolve_update_target; then echo \"TARGET=${TARGET_SHA}\"; "
         "else echo \"REFUSED ${RESOLVE_ERR}\"; fi\n" % (_shlex_q(_tsh_co), _ru_fn, _tsh_nofetch)],
        capture_output=True, text=True, env=dict(_tsh_env, PANEL_UPDATE_REF=""))
    check("install.sh: with no refs/remotes/origin/main the update stops and says so, and a tag "
          "of that name does not answer for it",
          _tsh_pre and "REFUSED The fetch left no refs/remotes/origin/main" in _tsh_r.stdout
          and _tsh_x not in _tsh_r.stdout,
          "fixture fell through to the tag=%s; out=%r err=%r" % (
              _tsh_pre, _tsh_r.stdout[-200:], _tsh_r.stderr[-200:]))
    _tsh_co, _tsh_pre = _tsh_noref("noref-fc")
    _tsh_r = _sh_sub.run(
        ["bash", "-c", "set -euo pipefail\ndie() { echo \"DIE $*\" >&2; exit 1; }\n"
         "SRC=''\nPANEL_DIR=%s\nDEFAULT_BRANCH=main\n%s%s%sfetch_code\n"
         % (_shlex_q(_tsh_co), _ru_fn, _tsh_fc, _tsh_nofetch)],
        capture_output=True, text=True, env=dict(_tsh_env, PANEL_UPDATE_REF=""))
    check("install.sh: ...and fetch_code resets nothing",
          _tsh_pre and _tsh_r.returncode != 0
          and "DIE The fetch left no refs/remotes/origin/main" in _tsh_r.stderr
          and _tsh_git("-C", _tsh_co, "rev-parse", "HEAD") == _tsh_a,
          "fixture fell through to the tag=%s; rc=%s HEAD %s (A %s, X %s) err=%r" % (
              _tsh_pre, _tsh_r.returncode, _tsh_git("-C", _tsh_co, "rev-parse", "HEAD"), _tsh_a,
              _tsh_x, _tsh_r.stderr[-200:]))

    # A single-branch clone of main that tracks ANOTHER branch. Its configured refspec covers main
    # only, so a fetch naming just the SOURCE landed in FETCH_HEAD and refs/remotes/origin/dev never
    # appeared: the target came out as the unresolved name. The fetch names its destination now —
    # and fetches no tag with it (one pushed onto dev after the clone shows whether it would).
    _tsh_sbc = os.path.join(_tsh_sb, "single-dev")
    _tsh_git("clone", "-q", "--single-branch", "--branch", "main", "file://" + _tsh_up, _tsh_sbc)
    _tsh_git("-C", _tsh_up, "update-ref", "refs/tags/late-on-dev", _tsh_d2)
    _tsh_pre = not _tsh_has(_tsh_sbc, "refs/remotes/origin/dev")
    _tsh_r = _sh_sub.run(
        ["bash", "-c", "set -euo pipefail\nSRC=''\nPANEL_DIR=%s\nDEFAULT_BRANCH=dev\n%s"
         "resolve_update_target\necho \"TARGET=${TARGET_SHA}\"\n" % (_shlex_q(_tsh_sbc), _ru_fn)],
        capture_output=True, text=True, env=dict(_tsh_env, PANEL_UPDATE_REF=""))
    _tsh_got = _tsh_r.stdout.strip().rpartition("TARGET=")[2]
    check("install.sh: a single-branch clone tracking another branch updates to THAT branch's tip",
          _tsh_pre and _tsh_got == _tsh_d2,
          "no tracking ref before=%s; target %r, want D2 %s; err=%r" % (
              _tsh_pre, _tsh_got, _tsh_d2, _tsh_r.stderr[-200:]))
    check("install.sh: ...and that fetch brought no tag along",
          _tsh_got == _tsh_d2 and not _tsh_has(_tsh_sbc, "refs/tags/late-on-dev"),
          "late-on-dev fetched=%s" % _tsh_has(_tsh_sbc, "refs/tags/late-on-dev"))
    _tsh_git("-C", _tsh_up, "update-ref", "-d", "refs/tags/late-on-dev")

    _tsh_co = _tsh_clone("fc-last")
    _tsh_r = _sh_sub.run(
        ["bash", "-c", "set -euo pipefail\ndie() { echo \"DIE $*\" >&2; exit 1; }\n"
         "SRC=''\nPANEL_DIR=%s\nDEFAULT_BRANCH=main\n%s%s"
         "eval \"$(declare -f _gitc | sed '1s/^_gitc/_gitc_real/')\"\n"
         "_gitc() { case \" $* \" in *' --prune '*) return 1 ;; esac; _gitc_real \"$@\"; }\n"
         "fetch_code\n" % (_shlex_q(_tsh_co), _ru_fn, _tsh_fc)],
        capture_output=True, text=True, env=dict(_tsh_env, PANEL_UPDATE_REF=""))
    check("install.sh: ...and fetch_code's LAST-resort fetch moves the branch, not a tag named main",
          _tsh_git("-C", _tsh_co, "rev-parse", "HEAD") == _tsh_c,
          "HEAD %s want C %s rc=%s err=%r" % (_tsh_git("-C", _tsh_co, "rev-parse", "HEAD"), _tsh_c,
                                             _tsh_r.returncode, _tsh_r.stderr[-200:]))

    # The panel: its own git calls, run for real against a clone (PANEL_DIR pointed at it; only the
    # tracked branch, the CI lookup, the config store and the launcher are stubbed). Tags pushed
    # AFTER the clone, one on main's tip and one on a commit on no branch, show whether the branch
    # list's refresh, or the update check's fetch, goes and fetches tags the panel never reads. (The
    # update check's fetch names a DESTINATION, and git follows tags into what such a fetch brings
    # unless told --no-tags: late-on-main, on the tip it fetches, is the one it would take.)
    from panel.core import config as _tsh_cfgmod
    _tsh_so = _tsh_clone("panel")
    _tsh_shallow = os.path.join(_tsh_sb, "panel-shallow")
    _tsh_git("clone", "-q", "--depth", "1", "--no-single-branch", "--branch", "main",
             "file://" + _tsh_up, _tsh_shallow)
    _tsh_git("-C", _tsh_up, "update-ref", "refs/tags/late-on-main", _tsh_c)
    _tsh_git("-C", _tsh_up, "checkout", "-q", "--detach", _tsh_a)
    _tsh_y = _tsh_commit({"app.py": "y = 1\n"}, "Y on no branch")
    _tsh_git("-C", _tsh_up, "checkout", "-q", "main")
    _tsh_git("-C", _tsh_up, "update-ref", "refs/tags/late-off-branch", _tsh_y)
    _tsh_pre = _tsh_shadowed(_tsh_so)
    _tsh_saved = (SO.PANEL_DIR, SO._tracked_branch, SO._remote_ci_state, SO._launch_installer,
                  _tsh_cfgmod.load_config, _tsh_cfgmod.update_config)
    _tsh_env_saved = {_k: os.environ.get(_k) for _k in ("GIT_CONFIG_GLOBAL", "GIT_CONFIG_NOSYSTEM")}
    _tsh_branch = {"v": "main"}
    try:
        os.environ["GIT_CONFIG_GLOBAL"], os.environ["GIT_CONFIG_NOSYSTEM"] = os.devnull, "1"
        SO.PANEL_DIR = _tsh_so
        SO._tracked_branch = lambda: _tsh_branch["v"]
        SO._remote_ci_state = lambda sha: "passing"

        def _tsh_status():
            try:
                return SO._compute_update_status()
            except Exception as _tsh_e:
                return {"raised": repr(_tsh_e)}

        def _tsh_cal(sha):
            """The version a commit should read as: its committer time as a UTC date, YYYY.M.D."""
            _tsh_ct = _tsh_git("-C", _tsh_up, "log", "-1", "--format=%ct", sha)
            return "%d.%d.%d" % _time.gmtime(int(_tsh_ct))[:3] if _tsh_ct.isdigit() else "?!"

        _tsh_st = _tsh_status()
        _tsh_subjects = [c.split(" ", 1)[-1] for c in _tsh_st.get("changes") or []]
        check("update status: a tag named origin/main does not stand in for the branch",
              _tsh_pre and _tsh_st.get("update_available") is True
              and _tsh_st.get("target_sha") == _tsh_c
              and _tsh_st.get("remote_version") == _tsh_cal(_tsh_c)
              and _tsh_subjects == ["C main tip", "B on main"],
              "fixture shadowed=%s; C=%s X=%s got %r" % (
                  _tsh_pre, _tsh_c[:7], _tsh_x[:7],
                  {k: _tsh_st.get(k) for k in ("update_available", "target_sha", "remote_version",
                                               "changes", "raised", "message")}))
        check("update status: ...its fetch moved the BRANCH, not a tag named main",
              _tsh_git("-C", _tsh_so, "rev-parse", "refs/remotes/origin/main") == _tsh_c,
              "refs/remotes/origin/main is %s, want C %s" % (
                  _tsh_git("-C", _tsh_so, "rev-parse", "refs/remotes/origin/main"), _tsh_c))
        check("update status: ...and its fetch brought no tag along, not even one on the tip it fetched",
              not _tsh_has(_tsh_so, "refs/tags/late-on-main"), "late-on-main fetched")
        # A tracked NON-default branch takes its own path through the same function: the tip,
        # its version and its changelog are all read off the ref.
        _tsh_branch["v"] = "dev"
        _tsh_sd = _tsh_status()
        _tsh_dsubj = [c.split(" ", 1)[-1] for c in _tsh_sd.get("changes") or []]
        check("update status: ...on a non-default branch too (tip, version and changelog)",
              _tsh_sd.get("target_sha") == _tsh_d2 and _tsh_sd.get("remote_version") == _tsh_cal(_tsh_d2)
              and _tsh_dsubj == ["D2 dev tip", "D1 on dev"],
              "D2=%s X=%s got %r" % (_tsh_d2[:7], _tsh_x[:7], {k: _tsh_sd.get(k) for k in (
                  "target_sha", "remote_version", "changes", "raised", "message")}))

        # The branch switcher. `%(refname:short)` is the shortest UNAMBIGUOUS name, so with a tag
        # `origin/main` present, main came back as `remotes/origin/main` and dropped off the list.
        try:
            _tsh_bl, _ = SO.list_panel_branches()
        except Exception as _tsh_e:
            _tsh_bl = ["raised " + repr(_tsh_e)]
        check("branch list: main is listed although a tag named origin/main exists",
              _tsh_shadowed(_tsh_so) and {"main", "dev", "feature/dev3"} <= set(_tsh_bl)
              and "HEAD" not in _tsh_bl, repr(_tsh_bl))
        check("branch list: ...and refreshing it fetched no tag, not even one on no branch",
              not _tsh_has(_tsh_so, "refs/tags/late-off-branch")
              and not _tsh_has(_tsh_so, "refs/tags/late-on-main"),
              "late-off-branch=%s late-on-main=%s" % (
                  _tsh_has(_tsh_so, "refs/tags/late-off-branch"),
                  _tsh_has(_tsh_so, "refs/tags/late-on-main")))
        _tsh_was_shallow = _tsh_git("-C", _tsh_shallow, "rev-parse", "--is-shallow-repository")
        SO.PANEL_DIR = _tsh_shallow
        SO._fetch_all_branches()
        SO.PANEL_DIR = _tsh_so
        check("branch list: ...nor did the FIRST refresh of a shallow clone (the --unshallow fetch)",
              _tsh_was_shallow == "true"
              and _tsh_git("-C", _tsh_shallow, "rev-parse", "--is-shallow-repository") == "false"
              and not _tsh_has(_tsh_shallow, "refs/tags/late-off-branch")
              and not _tsh_has(_tsh_shallow, "refs/tags/late-on-main"),
              "was_shallow=%s late-off-branch=%s late-on-main=%s" % (
                  _tsh_was_shallow, _tsh_has(_tsh_shallow, "refs/tags/late-off-branch"),
                  _tsh_has(_tsh_shallow, "refs/tags/late-on-main")))

        # Switching: the branch must exist by its EXACT name. ls-remote tail-matches its pattern,
        # so `dev3` was "confirmed" by `feature/dev3` and the panel then tracked a branch that does
        # not exist. `dev` (which exists — beside a TAG named dev) is the control.
        _tsh_cfg, _tsh_launched = {}, []
        _tsh_cfgmod.load_config = lambda: dict(_tsh_cfg)
        _tsh_cfgmod.update_config = lambda fn: (fn(_tsh_cfg), dict(_tsh_cfg))[1]
        SO._launch_installer = lambda target_ref="", branch="", started_msg=None: (
            _tsh_launched.append(branch), (True, "started"))[1]
        _tsh_no = SO.panel_switch_branch("dev3")
        _tsh_yes = SO.panel_switch_branch("dev")
        check("switch-branch: a branch is confirmed by its exact name, not one ending in it",
              _tsh_no[0] is False and "doesn't exist" in _tsh_no[1]
              and _tsh_yes[0] is True and _tsh_launched == ["dev"]
              and _tsh_cfg.get("panel_branch") == "dev",
              "dev3=%r dev=%r launched=%r cfg=%r" % (_tsh_no, _tsh_yes, _tsh_launched, _tsh_cfg))

        # A single-branch clone of main tracking ANOTHER branch: a fetch that named only a source
        # never created refs/remotes/origin/dev, and the card called that "up to date".
        _tsh_sbp = os.path.join(_tsh_sb, "panel-single")
        _tsh_git("clone", "-q", "--single-branch", "--branch", "main", "file://" + _tsh_up,
                 _tsh_sbp)
        _tsh_pre = not _tsh_has(_tsh_sbp, "refs/remotes/origin/dev")
        SO.PANEL_DIR, _tsh_branch["v"] = _tsh_sbp, "dev"
        _tsh_ss = _tsh_status()
        check("update status: a single-branch clone tracking another branch sees that branch's tip",
              _tsh_pre and _tsh_ss.get("update_available") is True
              and _tsh_ss.get("target_sha") == _tsh_d2,
              "no tracking ref before=%s; D2=%s got %r" % (_tsh_pre, _tsh_d2[:7], {
                  k: _tsh_ss.get(k) for k in ("update_available", "target_sha", "fetched",
                                              "message", "raised")}))
        # ...and a remote-tracking ref that is MISSING is neither "up to date" nor answered by a
        # tag named refs/remotes/origin/main, which is where git's lookup goes without it. The
        # fetch is made a no-op so nothing re-creates the ref.
        _tsh_nr = _tsh_clone("panel-noref")
        _tsh_git("-C", _tsh_nr, "update-ref", "-d", "refs/remotes/origin/main")
        _tsh_git("-C", _tsh_nr, "update-ref", "refs/tags/refs/remotes/origin/main", _tsh_x)
        _tsh_pre = _tsh_git("-C", _tsh_nr, "rev-parse", "refs/remotes/origin/main") == _tsh_x
        _tsh_real_git = SO._git
        SO._git = lambda args, timeout=45: (
            ("", "", 0) if args[:1] == ["fetch"] else _tsh_real_git(args, timeout=timeout))
        SO.PANEL_DIR, _tsh_branch["v"] = _tsh_nr, "main"
        try:
            _tsh_ns = _tsh_status()
        finally:
            SO._git = _tsh_real_git
        check("update status: with no refs/remotes/origin/main it says so, and a tag of that name "
              "does not stand in for it",
              _tsh_pre and _tsh_ns.get("fetched") is False and _tsh_ns.get("update_available") is False
              and "no branch 'main'" in (_tsh_ns.get("message") or "")
              and _tsh_ns.get("target_sha") != _tsh_x,
              "fixture fell through to the tag=%s; X=%s got %r" % (_tsh_pre, _tsh_x[:7], {
                  k: _tsh_ns.get(k) for k in ("fetched", "update_available", "target_sha",
                                              "message", "raised")}))
    finally:
        (SO.PANEL_DIR, SO._tracked_branch, SO._remote_ci_state, SO._launch_installer,
         _tsh_cfgmod.load_config, _tsh_cfgmod.update_config) = _tsh_saved
        for _k, _v in _tsh_env_saved.items():
            if _v is None:
                os.environ.pop(_k, None)
            else:
                os.environ[_k] = _v
finally:
    _shutil.rmtree(_tsh_sb, ignore_errors=True)

# ── FIRST-PARENT: a commit the branch reaches only through a merge was never the branch ────────
# "An ancestor of main" admits more than main ever was. A pull request merged with a merge commit
# (--no-ff) brings every one of its commits into main's ancestry, including an intermediate one
# whose change was reverted before the merge: never main's tip, never what main's CI ran. The
# update check's walk offered such a commit as the verified target while the merge was still being
# checked (its CI state is its pull-request run's, or none — and "unknown" was then accepted), and
# install.sh's pin checks accepted it. Main's own line is its FIRST-PARENT history.
#
# The fixture: main is A, then M (a --no-ff merge of a pull request E-F-G, where F reverts E), then
# T. Main's first-parent line is T, M, A; E, F and G are ancestors of M through its second parent
# only. Each clone is checked out at A unless the case says otherwise.
_fp_sb = _tempfile.mkdtemp(prefix="firstparent-")
try:
    _fp_up = os.path.join(_fp_sb, "up")

    def _fp_git(*a):
        return _sh_sub.run(["git", *a], capture_output=True, text=True, env=_tsh_env).stdout.strip()

    def _fp_commit(files, msg):
        for _fp_p, _fp_body in files.items():
            with open(os.path.join(_fp_up, _fp_p), "w") as _fp_fh:
                _fp_fh.write(_fp_body)
            _fp_git("-C", _fp_up, "add", _fp_p)
        _fp_git("-C", _fp_up, "commit", "-q", "-m", msg)
        return _fp_git("-C", _fp_up, "rev-parse", "HEAD")

    _fp_git("init", "-q", "-b", "main", _fp_up)
    _pad_history(_fp_up, _tsh_env)
    _fp_a = _fp_commit({"VERSION": "1.0.0\n", "app.py": "a = 1\n"}, "A base")
    _fp_git("-C", _fp_up, "checkout", "-q", "-b", "pr")
    _fp_side = (_fp_commit({"VERSION": "6.6.6\n", "app.py": "intermediate = 1\n"}, "E intermediate"),
                _fp_commit({"VERSION": "1.0.0\n", "app.py": "a = 1\n"}, "F revert E"),
                _fp_commit({"app.py": "a = 2\n"}, "G the PR's final state"))
    _fp_e = _fp_side[0]
    _fp_git("-C", _fp_up, "checkout", "-q", "main")
    _fp_git("-C", _fp_up, "merge", "-q", "--no-ff", "-m", "M merge the pull request", "pr")
    _fp_m = _fp_git("-C", _fp_up, "rev-parse", "HEAD")
    _fp_git("-C", _fp_up, "branch", "-q", "-D", "pr")
    _fp_t = _fp_commit({"VERSION": "1.2.0\n", "app.py": "a = 3\n"}, "T main tip")
    # The premise: E IS an ancestor of main (so an ancestry check would take it), and is NOT on
    # main's first-parent line.
    _fp_premise = (_sh_sub.run(["git", "-C", _fp_up, "merge-base", "--is-ancestor", _fp_e, "main"],
                               capture_output=True, env=_tsh_env).returncode == 0
                   and _fp_e not in _fp_git("-C", _fp_up, "rev-list", "--first-parent", "main"))

    def _fp_clone(name, head):
        co = os.path.join(_fp_sb, name)
        _fp_git("clone", "-q", "file://" + _fp_up, co)
        _fp_git("-C", co, "reset", "-q", "--hard", head)
        return co

    # Everything below runs install.sh's functions over main's 4,000-commit line with a TMPDIR bash
    # cannot write (see _pad_history), so each positive control also shows the line is STREAMED.
    _fp_tmp_ok, _fp_tmp_why = _needs_tmpfile(_fp_up, "main", _tsh_env)
    check("install.sh: (premise) the update checks run over a line a here-string cannot hold under "
          "the harness's TMPDIR", _fp_tmp_ok, _fp_tmp_why)
    _fp_env = dict(_tsh_env, TMPDIR=_NOWRITE_TMP)

    def _fp_resolve_run(co, pin):
        return _sh_sub.run(["bash", "-c", "set -euo pipefail\nSRC=''\nPANEL_DIR=%s\nDEFAULT_BRANCH=main\n"
                            "%sif resolve_update_target; then echo \"TARGET=${TARGET_SHA}\"; "
                            "else echo \"REFUSED ${RESOLVE_ERR}\"; fi\n" % (_shlex_q(co), _ru_fn)],
                           capture_output=True, text=True, env=dict(_fp_env, PANEL_UPDATE_REF=pin))

    def _fp_resolve(co, pin):
        r = _fp_resolve_run(co, pin)
        return (r.stdout.strip().rpartition("TARGET=")[2]
                or "rc=%s %s %s" % (r.returncode, r.stdout[-200:], r.stderr[-200:]))

    def _fp_fetch_code(co, pin):
        r = _sh_sub.run(["bash", "-c", "set -euo pipefail\ndie() { echo \"DIE $*\" >&2; exit 1; }\n"
                         "SRC=''\nPANEL_DIR=%s\nDEFAULT_BRANCH=main\n%s%sfetch_code\n"
                         % (_shlex_q(co), _ru_fn, _tsh_fc)],
                        capture_output=True, text=True, env=dict(_fp_env, PANEL_UPDATE_REF=pin))
        return (_fp_git("-C", co, "rev-parse", "HEAD"),
                "rc=%s out=%r err=%r" % (r.returncode, r.stdout[-600:], r.stderr[-800:]))

    # The function itself, under install.sh's own shell options: the TIP is the first line out,
    # where a `grep -q` pipe loses rev-list to SIGPIPE, and the whole line is where a here-string
    # needs its temp file. Absent ids, an empty one and a ref that does not exist are not on it.
    _fp_fpl_co = _fp_clone("fpl", _fp_t)
    _fp_fpl_oldest = _fp_git("-C", _fp_fpl_co, "rev-list", "--max-parents=0", "main")

    def _fp_fpl(sha, ref="refs/remotes/origin/main"):
        return _sh_sub.run(["bash", "-c", "set -euo pipefail\nPANEL_DIR=%s\n%s"
                            "_on_first_parent_line _gitc %s %s\n"
                            % (_shlex_q(_fp_fpl_co), _ru_fn, _shlex_q(sha), _shlex_q(ref))],
                           capture_output=True, text=True, env=_fp_env).returncode

    _fp_fpl_got = {"tip": _fp_fpl(_fp_t), "merge": _fp_fpl(_fp_m), "oldest": _fp_fpl(_fp_fpl_oldest),
                   "E": _fp_fpl(_fp_e), "absent": _fp_fpl("0123456789abcdef" * 2 + "01234567"),
                   "empty": _fp_fpl(""), "no-ref": _fp_fpl(_fp_t, "refs/remotes/origin/nope")}
    check("install.sh: _on_first_parent_line finds the tip, the merge and the oldest commit of a "
          "4,000-commit line with no writable TMPDIR, and nothing off it",
          _fp_fpl_got == {"tip": 0, "merge": 0, "oldest": 0, "E": 1, "absent": 1, "empty": 1,
                          "no-ref": 1}, repr(_fp_fpl_got))

    # awk compares two values that both LOOK numeric AS NUMBERS, in mawk (Ubuntu's awk) and gawk
    # alike: a commit id of digits and one 'e' is a number to it, and every "0e<digits>" is 0. So
    # `$0 == want` called two different ids equal. The line comes from a stub git here, since no
    # real commit id of that shape is at hand; the comparison is the whole question.
    _fp_num_on, _fp_num_off = "0e" + "1" * 38, "0e" + "2" * 38

    def _fp_fpl_num(sha):
        return _sh_sub.run(["bash", "-c", "set -euo pipefail\n%s"
                            "_stubgit() { printf '%%s\\n' %s %s %s; }\n"
                            "_on_first_parent_line _stubgit %s refs/remotes/origin/main\n"
                            % (_inst_shfn("_on_first_parent_line"), "a" * 40, _fp_num_on, "b" * 40,
                               _shlex_q(sha))],
                           capture_output=True, text=True).returncode

    _fp_num_got = {"same": _fp_fpl_num(_fp_num_on), "numerically-equal": _fp_fpl_num(_fp_num_off)}
    check("install.sh: _on_first_parent_line compares ids as STRINGS: an id awk reads as the same "
          "number as one on the line (0e1... vs 0e2...) is not on it",
          _fp_num_got == {"same": 0, "numerically-equal": 1}, repr(_fp_num_got))
    _fp_awk_re = _re.compile(r"""awk -v want="[^"]*" '([^']*)'""")
    _fp_awk_inst = _fp_awk_re.findall(_inst_shfn("_on_first_parent_line"))
    _fp_awk_dep = _fp_awk_re.findall(_deploy_raw)
    check("deploy: the verify step's first-parent test is install.sh's awk program, byte for byte "
          "(string comparison included)",
          len(_fp_awk_inst) == 1 and _fp_awk_dep == _fp_awk_inst,
          "install.sh %r, deploy.yml %r" % (_fp_awk_inst, _fp_awk_dep))

    # A pin on E is not verified — and not replaced by main's TIP either, which nothing verified (T's
    # CI is still running): the checkout, at A on main, stays where it is.
    _fp_got = _fp_resolve(_fp_clone("ru-e", _fp_a), _fp_e)
    check("install.sh: a pin main reaches only through a merge (a PR's intermediate commit) is not "
          "the target, and neither is the tip",
          _fp_premise and _fp_got == _fp_a, "premise=%s; target %s, want HEAD A %s (E %s, tip T %s)"
          % (_fp_premise, _fp_got, _fp_a, _fp_e, _fp_t))
    _fp_got = _fp_resolve(_fp_clone("ru-m", _fp_a), _fp_m)
    check("install.sh: ...while a pin on the merge commit is (positive control)",
          _fp_got == _fp_m, "target %s, want M %s" % (_fp_got, _fp_m))
    _fp_got = _fp_resolve(_fp_clone("ru-m-abbrev", _fp_a), _fp_m[:12])
    check("install.sh: ...and so is an ABBREVIATED pin of it, resolved to the full id first",
          _fp_got == _fp_m, "target %s, want M %s (pin %s)" % (_fp_got, _fp_m, _fp_m[:12]))
    _fp_head, _fp_why = _fp_fetch_code(_fp_clone("fc-e", _fp_a), _fp_e)
    check("install.sh: fetch_code never resets to that intermediate commit either, nor to the tip",
          _fp_premise and _fp_head == _fp_a and "Keeping %s" % _fp_a in _fp_why,
          "HEAD %s, want A %s (E %s, tip T %s) %s" % (_fp_head, _fp_a, _fp_e, _fp_t, _fp_why))
    _fp_head, _fp_why = _fp_fetch_code(_fp_clone("fc-m", _fp_a), _fp_m)
    check("install.sh: ...and resets to the merge commit when that is the pin (positive control)",
          _fp_head == _fp_m, "HEAD %s, want M %s %s" % (_fp_head, _fp_m, _fp_why))
    # "Never backwards" asks whether HEAD is an ANCESTOR of main, where the pin needs the
    # first-parent line: HEAD is what the host already runs, not something being verified. A HEAD
    # on E (put there by hand, or by an older installer) contains the pin A and is an ancestor of
    # main, so it stays rather than be reset backwards to A...
    _fp_got = _fp_resolve(_fp_clone("ru-stay-e", _fp_e), _fp_a)
    check("install.sh: 'never backwards' keeps a HEAD that contains the pin and is main's ancestor, "
          "even one main reaches only through a merge",
          _fp_premise and _fp_got == _fp_e, "target %s, want HEAD E %s (pin A %s)" % (
              _fp_got, _fp_e, _fp_a))
    # ...and does not keep it there for good: a pin NEWER than that HEAD is not its ancestor, so
    # the update moves it forward.
    _fp_got = _fp_resolve(_fp_clone("ru-fwd-e", _fp_e), _fp_m)
    check("install.sh: ...while a newer verified pin still moves that HEAD forward",
          _fp_got == _fp_m, "target %s, want the pin M %s (HEAD E %s)" % (_fp_got, _fp_m, _fp_e))
    _fp_got = _fp_resolve(_fp_clone("ru-stay-m", _fp_m), _fp_a)
    check("install.sh: ...while a HEAD on the merge commit stays where it is (positive control)",
          _fp_got == _fp_m, "target %s, want HEAD M %s (pin A %s)" % (_fp_got, _fp_m, _fp_a))

    # A pin that was GIVEN and cannot be verified is not "no pin". It used to fall back to the
    # branch's tip — T here, which nothing verified — so the deploy of a commit that passed CI, or
    # the panel's update to one, installed whatever the tip was by then. Now the update does not
    # move. A checkout on main (A) stays where it is, and says why: that warning is what the
    # deploy's log and the panel's update log show above "Already up to date".
    _fp_absent = "0123456789abcdef" * 2 + "01234567"
    _fp_hold = {}
    for _fp_what, _fp_pin in (("side of a merge", _fp_e), ("not in this clone", _fp_absent),
                              ("read as an option", "--all")):
        _fp_r = _fp_resolve_run(_fp_clone("ru-hold-%d" % len(_fp_hold), _fp_a), _fp_pin)
        _fp_hold[_fp_what] = (
            "TARGET=%s" % _fp_a in _fp_r.stdout
            and "WARN The commit this update is pinned to, %s, is not on main's first-parent line"
            % _fp_pin in _fp_r.stderr
            and "does not fall back to main's tip" in _fp_r.stderr,
            "rc=%s out=%r err=%r" % (_fp_r.returncode, _fp_r.stdout[-200:], _fp_r.stderr[-300:]))
    check("install.sh: an update pinned to a commit it cannot verify keeps a checkout on main where "
          "it is, and says why — it does not take the unverified tip",
          all(_v[0] for _v in _fp_hold.values()), repr(_fp_hold))
    # ...and a checkout NOT on main (a local commit) has nothing safe to stay at: the update stops,
    # naming the pin, and changes nothing — resolve_update_target refuses, fetch_code resets nothing.
    def _fp_local(name):
        co = _fp_clone(name, _fp_a)
        _fp_git("-C", co, "commit", "-q", "--allow-empty", "-m", "a local commit")
        return co, _fp_git("-C", co, "rev-parse", "HEAD")

    _fp_lco, _fp_lsha = _fp_local("ru-stop")
    _fp_r = _fp_resolve_run(_fp_lco, _fp_e)
    check("install.sh: ...while a checkout off main stops the update, naming the pin, instead of "
          "taking the tip",
          "REFUSED The commit this update is pinned to, %s," % _fp_e in _fp_r.stdout
          and "checkout (%s) is not on main to stay at" % _fp_lsha in _fp_r.stdout
          and "does not\n     fall back to main's tip" in _fp_r.stdout and "TARGET=" not in _fp_r.stdout,
          "rc=%s out=%r err=%r" % (_fp_r.returncode, _fp_r.stdout[-300:], _fp_r.stderr[-200:]))
    _fp_lco, _fp_lsha = _fp_local("fc-stop")
    _fp_head, _fp_why = _fp_fetch_code(_fp_lco, _fp_e)
    check("install.sh: ...and fetch_code dies with that reason, the checkout untouched",
          _fp_head == _fp_lsha and "DIE The commit this update is pinned to, %s," % _fp_e in _fp_why
          and "Nothing was reset." in _fp_why, "HEAD %s, want %s; %s" % (_fp_head, _fp_lsha, _fp_why))
    # ...and the update's own caller turns it into the error the operator reads, having changed
    # nothing: the real resolve_update_target, through the block that calls it.
    _fp_ci_i = _inst.index('    CURRENT_SHA=""; TARGET_SHA=""; RESOLVE_ERR=""\n    if ! resolve_update_target; then\n')
    _fp_ci_blk = _inst[_fp_ci_i:_inst.index("\n    fi\n", _fp_ci_i) + len("\n    fi\n")]
    _fp_lco, _fp_lsha = _fp_local("caller-stop")
    _fp_r = _sh_sub.run(["bash", "-c", "set -euo pipefail\ndie() { echo \"DIE $*\"; exit 1; }\n"
                         "SRC=''\nPANEL_DIR=%s\nDEFAULT_BRANCH=main\n%s%secho CONTINUED\n"
                         % (_shlex_q(_fp_lco), _ru_fn, _fp_ci_blk)],
                        capture_output=True, text=True, env=dict(_fp_env, PANEL_UPDATE_REF=_fp_e))
    check("install.sh: ...and the update stops with that error, not 'couldn't reach the source'",
          "DIE The commit this update is pinned to, %s," % _fp_e in _fp_r.stdout
          and "Nothing was changed." in _fp_r.stdout and "Couldn't reach" not in _fp_r.stdout
          and "CONTINUED" not in _fp_r.stdout
          and _fp_git("-C", _fp_lco, "rev-parse", "HEAD") == _fp_lsha,
          "rc=%s out=%r" % (_fp_r.returncode, _fp_r.stdout[-400:]))
    # ...and a fetch that FAILS stops it, in the real resolve_update_target through the same caller:
    # an origin that is gone. Carrying on would take the last-fetched (stale) tracking ref for the
    # branch. (The check below this block stubs resolve_update_target, so it cannot see this.)
    _fp_off = _fp_clone("caller-offline", _fp_a)
    _fp_git("-C", _fp_off, "remote", "set-url", "origin", "file://" + os.path.join(_fp_sb, "gone"))
    _fp_r = _sh_sub.run(["bash", "-c", "set -euo pipefail\ndie() { echo \"DIE $*\"; exit 1; }\n"
                         "SRC=''\nPANEL_DIR=%s\nDEFAULT_BRANCH=main\n%s%secho CONTINUED\n"
                         % (_shlex_q(_fp_off), _ru_fn, _fp_ci_blk)],
                        capture_output=True, text=True, env=dict(_fp_env, PANEL_UPDATE_REF=""))
    check("install.sh: ...and an update whose fetch FAILS stops, saying it couldn't reach the source",
          "DIE Couldn't reach the update source" in _fp_r.stdout and "CONTINUED" not in _fp_r.stdout,
          "rc=%s out=%r" % (_fp_r.returncode, _fp_r.stdout[-400:]))

    # A FOXTROT push. The host was deployed to S1, main's tip at the time. Then main was merged into
    # another branch (X, whose FIRST parent is that branch's O1) and main fast-forwarded to X: S1 is
    # now reachable from main only through X's second parent, off main's first-parent line. A late
    # deploy of B2 — older, and still on the line — arrives. S1 contains B2 and is main's ancestor:
    # the host stays at S1. The first-parent rule for HEAD reset it BACKWARDS to B2.
    _fx_up = os.path.join(_fp_sb, "fox-up")
    _fp_git("init", "-q", "-b", "main", _fx_up)
    _pad_history(_fx_up, _tsh_env)

    # Each commit changes a file the panel would run (its own, so the merge below cannot conflict):
    # an update whose commits change nothing a panel runs is not offered at all, and these checks
    # are about WHICH commit is offered.
    _fx_n = [0]

    def _fx_commit(msg):
        _fx_n[0] += 1
        with open(os.path.join(_fx_up, "fx%d.py" % _fx_n[0]), "w", encoding="utf-8") as _fx_fh:
            _fx_fh.write("# %s\n" % msg)
        _fp_git("-C", _fx_up, "add", "fx%d.py" % _fx_n[0])
        _fp_git("-C", _fx_up, "commit", "-q", "-m", msg)
        return _fp_git("-C", _fx_up, "rev-parse", "HEAD")

    _fx_b1, _fx_b2 = _fx_commit("B1"), _fx_commit("B2")
    _fx_s1 = _fx_commit("S1: main's tip when the host was deployed")
    _fp_git("-C", _fx_up, "checkout", "-q", "-b", "other", _fx_b2)
    _fx_o1 = _fx_commit("O1 on another branch")
    _fp_git("-C", _fx_up, "merge", "-q", "--no-ff", "-m", "X: merge main into other", "main")
    _fx_x = _fp_git("-C", _fx_up, "rev-parse", "HEAD")
    _fp_git("-C", _fx_up, "checkout", "-q", "main")
    _fp_git("-C", _fx_up, "merge", "-q", "--ff-only", "other")
    _fx_line = _fp_git("-C", _fx_up, "rev-list", "--first-parent", "main").split()
    _fx_premise = (_fp_git("-C", _fx_up, "rev-parse", "main") == _fx_x
                   and _fx_s1 not in _fx_line and _fx_b2 in _fx_line and _fx_o1 in _fx_line
                   and _sh_sub.run(["git", "-C", _fx_up, "merge-base", "--is-ancestor", _fx_s1, "main"],
                                   env=_tsh_env).returncode == 0)

    def _fx_clone(name, head):
        co = os.path.join(_fp_sb, name)
        _fp_git("clone", "-q", "file://" + _fx_up, co)
        _fp_git("-C", co, "reset", "-q", "--hard", head)
        return co

    _fp_got = _fp_resolve(_fx_clone("fx-ru", _fx_s1), _fx_b2)
    check("install.sh: after a foxtrot push, a host on main's old tip is not moved back to an older "
          "pin",
          _fx_premise and _fp_got == _fx_s1,
          "premise=%s; target %s, want HEAD S1 %s (pin B2 %s, X %s)" % (
              _fx_premise, _fp_got, _fx_s1, _fx_b2, _fx_x))
    _fp_head, _fp_why = _fp_fetch_code(_fx_clone("fx-fc", _fx_s1), _fx_b2)
    check("install.sh: ...nor by fetch_code",
          _fx_premise and _fp_head == _fx_s1, "HEAD %s, want S1 %s (pin B2 %s) %s" % (
              _fp_head, _fx_s1, _fx_b2, _fp_why))
    _fp_got = _fp_resolve(_fx_clone("fx-fwd", _fx_s1), _fx_x)
    check("install.sh: ...while a pin on the new tip moves it forward (positive control)",
          _fp_got == _fx_x, "target %s, want X %s (HEAD S1 %s)" % (_fp_got, _fx_x, _fx_s1))
    # ...and a pin it cannot verify HOLDS that host rather than stopping the update: in the hold
    # rule, as in the stay rule, HEAD is "on the branch" by ANCESTRY. The case it exists for: a
    # re-run deploy of S1 itself, once the foxtrot has taken S1 off the line.
    _fp_r = _fp_resolve_run(_fx_clone("fx-hold", _fx_s1), _fx_s1)
    check("install.sh: ...and a pin the foxtrot took off the line holds that host where it is, "
          "rather than stopping the update",
          _fx_premise and "TARGET=%s" % _fx_s1 in _fp_r.stdout
          and "does not fall back to main's tip" in _fp_r.stderr,
          "rc=%s out=%r err=%r" % (_fp_r.returncode, _fp_r.stdout[-200:], _fp_r.stderr[-300:]))

    # SIDEWAYS. The same foxtrot, and a pin that IS on main's line but is neither S1's ancestor nor
    # its descendant: O1, the other branch's commit that X merged S1 into. The panel's update check
    # can offer it (its walk lists X and O1 while X is still in CI). "Never backwards" let it
    # through — O1 does not contain S1 — and the reset dropped S1. Now the host moves only to a pin
    # it is an ancestor of; otherwise it holds, and says why. X (above) still moves it forward.
    def _fx_anc(a, b):
        return _sh_sub.run(["git", "-C", _fx_up, "merge-base", "--is-ancestor", a, b],
                           env=_tsh_env).returncode

    _fx_side_premise = _fx_o1 in _fx_line and _fx_anc(_fx_o1, _fx_s1) == 1 and _fx_anc(_fx_s1, _fx_o1) == 1
    _fx_side_warn = ("WARN The commit this update is pinned to, %s, is on main's first-parent line, "
                     "but it neither contains this checkout (%s) nor is contained by it" % (_fx_o1, _fx_s1))
    _fp_r = _fp_resolve_run(_fx_clone("fx-side", _fx_s1), _fx_o1)
    check("install.sh: after a foxtrot push, a verified pin that neither contains the host's HEAD nor "
          "is contained by it (sideways) holds the host where it is, and says why",
          _fx_side_premise and "TARGET=%s" % _fx_s1 in _fp_r.stdout and _fx_side_warn in _fp_r.stderr,
          "premise=%s; rc=%s out=%r err=%r" % (_fx_side_premise, _fp_r.returncode, _fp_r.stdout[-200:],
                                               _fp_r.stderr[-400:]))
    _fp_head, _fp_why = _fp_fetch_code(_fx_clone("fx-side-fc", _fx_s1), _fx_o1)
    check("install.sh: ...nor does fetch_code move it sideways",
          _fx_side_premise and _fp_head == _fx_s1
          and "Keeping %s: the pinned commit %s is on main but does not contain this checkout" % (
              _fx_s1, _fx_o1) in _fp_why,
          "HEAD %s, want S1 %s (pin O1 %s) %s" % (_fp_head, _fx_s1, _fx_o1, _fp_why))
    # ...and the update's last line says it was NOT updated, and why — the line the deploy's log and
    # the panel's update card are read by (update_noop_line; the card test is further down).
    _fp_r = _sh_sub.run(["bash", "-c", "set -euo pipefail\nSRC=''\nPANEL_DIR=%s\nDEFAULT_BRANCH=main\n"
                         "%sresolve_update_target\nupdate_noop_line\n"
                         % (_shlex_q(_fx_clone("fx-side-last", _fx_s1)), _ru_fn)],
                        capture_output=True, text=True, env=dict(_fp_env, PANEL_UPDATE_REF=_fx_o1))
    check("install.sh: ...and its last line is 'Not updated: held at <HEAD>', naming the pin and why",
          _fp_r.returncode == 0 and _fp_r.stderr.rstrip().endswith(
              "WARN Not updated: held at %s, because the pinned commit %s is on main but does not "
              "contain this checkout, so moving to it would drop commits the checkout has. The panel "
              "was left running." % (_fx_s1[:10], _fx_o1)),
          "rc=%s err=%r" % (_fp_r.returncode, _fp_r.stderr[-400:]))
    # ...while a checkout OFF main (a local commit on S1) is still reset to that pin, as it always
    # was: the move-only-forward rule is for a HEAD on the branch.
    _fx_loc = _fx_clone("fx-side-local", _fx_s1)
    _fp_git("-C", _fx_loc, "commit", "-q", "--allow-empty", "-m", "a local commit")
    _fp_got = _fp_resolve(_fx_loc, _fx_o1)
    check("install.sh: ...while a local commit off main is still reset to the pin (positive control)",
          _fp_got == _fx_o1, "target %s, want O1 %s" % (_fp_got, _fx_o1))

    # SHALLOW. The installer clones --depth 1, and fetch_code unshallows before it decides, so
    # resolve_update_target decided on less history than fetch_code then acted on. On main at
    # R-B2-S1, a host cloned at S1 does not have B2: a deploy pinned to B2 (a late re-run) read as
    # "not verified" and held, with a warning that B2 was not on main. And once main is foxtrotted,
    # the fetch DOES bring B2 in, but S1's parents are past the shallow boundary, so B2 could not be
    # seen to be S1's ancestor: resolve_update_target chose B2 (or, with the sideways rule, held),
    # while fetch_code, unshallowed, kept S1 — a snapshot and a restart that ended where they began.
    # Each clone below is made exactly as the installer makes one, while main is at S1.
    _sw_up = os.path.join(_fp_sb, "shallow-up")
    _fp_git("init", "-q", "-b", "main", _sw_up)

    def _sw_commit(msg):
        _fp_git("-C", _sw_up, "commit", "-q", "--allow-empty", "-m", msg)
        return _fp_git("-C", _sw_up, "rev-parse", "HEAD")

    _sw_r, _sw_b2, _sw_s1 = _sw_commit("R"), _sw_commit("B2"), _sw_commit("S1")

    def _sw_clone(name):
        co = os.path.join(_fp_sb, name)
        _fp_git("clone", "-q", "--depth", "1", "--no-single-branch", "--branch", "main",
                "file://" + _sw_up, co)
        return co

    def _sw_has(co, sha):
        return _sh_sub.run(["git", "-C", co, "cat-file", "-e", sha + "^{commit}"],
                           capture_output=True, env=_tsh_env).returncode == 0

    def _sw_resolve(co, pin):
        return _sh_sub.run(["bash", "-c", "set -euo pipefail\nSRC=''\nPANEL_DIR=%s\nDEFAULT_BRANCH=main\n"
                            "%sif resolve_update_target; then echo \"TARGET=${TARGET_SHA} WHY=${UPD_WHY}\"; "
                            "else echo \"REFUSED ${RESOLVE_ERR}\"; fi\n" % (_shlex_q(co), _ru_fn)],
                           capture_output=True, text=True, env=dict(_tsh_env, PANEL_UPDATE_REF=pin))

    _sw_a = _sw_clone("sw-late")
    _sw_fox_ru, _sw_fox_fc, _sw_fox_plain = (_sw_clone("sw-fox-ru"), _sw_clone("sw-fox-fc"),
                                             _sw_clone("sw-fox-plain"))
    _sw_a_pre = (_fp_git("-C", _sw_a, "rev-parse", "--is-shallow-repository") == "true"
                 and not _sw_has(_sw_a, _sw_b2))
    _sw_a_cfg = _fp_git("-C", _sw_a, "config", "--get-all", "remote.origin.fetch")
    _fp_r = _sw_resolve(_sw_a, _sw_b2)
    check("install.sh: on a SHALLOW clone, an older verified pin it does not have yet is not "
          "'unverified': it is fetched before the decision, so the host stays, with no false warning",
          _sw_a_pre and "TARGET=%s WHY=stay" % _sw_s1 in _fp_r.stdout and "WARN" not in _fp_r.stderr,
          "shallow and without B2=%s; out=%r err=%r" % (_sw_a_pre, _fp_r.stdout[-200:],
                                                       _fp_r.stderr[-300:]))
    _sw_after = {"shallow": _fp_git("-C", _sw_a, "rev-parse", "--is-shallow-repository"),
                 "HEAD": _fp_git("-C", _sw_a, "rev-parse", "HEAD") == _sw_s1,
                 "tree clean": _fp_git("-C", _sw_a, "status", "--porcelain") == "",
                 "config": _fp_git("-C", _sw_a, "config", "--get-all", "remote.origin.fetch") == _sw_a_cfg}
    check("install.sh: ...resolve_update_target unshallows the clone and changes nothing else: HEAD, "
          "the working tree and the remote's config are as they were",
          _sw_after == {"shallow": "false", "HEAD": True, "tree clean": True, "config": True},
          repr(_sw_after))
    # Now the foxtrot (as in the fixture above): O1 on another branch from B2, X merges main (S1)
    # into it, and main fast-forwards to X. B2 is on X's first-parent line.
    _fp_git("-C", _sw_up, "checkout", "-q", "-b", "other", _sw_b2)
    _sw_commit("O1")
    _fp_git("-C", _sw_up, "merge", "-q", "--no-ff", "-m", "X", "main")
    _fp_git("-C", _sw_up, "checkout", "-q", "main")
    _fp_git("-C", _sw_up, "merge", "-q", "--ff-only", "other")
    # The premise, on a third clone: a plain fetch brings B2 in, and past the shallow boundary S1
    # does not reach it — while upstream, B2 IS S1's ancestor.
    _fp_git("-C", _sw_fox_plain, "fetch", "-q", "--no-tags", "origin",
            "+refs/heads/main:refs/remotes/origin/main")
    _sw_fox_premise = (_sw_has(_sw_fox_plain, _sw_b2)
                       and _sh_sub.run(["git", "-C", _sw_fox_plain, "merge-base", "--is-ancestor",
                                        _sw_b2, _sw_s1], env=_tsh_env).returncode == 1
                       and _sh_sub.run(["git", "-C", _sw_up, "merge-base", "--is-ancestor",
                                        _sw_b2, _sw_s1], env=_tsh_env).returncode == 0)
    _fp_r = _sw_resolve(_sw_fox_ru, _sw_b2)
    _fp_head, _fp_why = _fp_fetch_code(_sw_fox_fc, _sw_b2)
    check("install.sh: on a shallow clone after a foxtrot push, resolve_update_target and fetch_code "
          "make the SAME decision — both keep S1, which contains the pin — so nothing is snapshotted "
          "and restarted for nothing",
          _sw_fox_premise and "TARGET=%s WHY=stay" % _sw_s1 in _fp_r.stdout and _fp_head == _sw_s1
          and "Keeping %s: it is on main and already contains the verified commit %s" % (_sw_s1, _sw_b2)
          in _fp_why,
          "premise=%s; resolve out=%r err=%r; fetch_code HEAD %s %s" % (
              _sw_fox_premise, _fp_r.stdout[-200:], _fp_r.stderr[-300:], _fp_head, _fp_why))

    # ── How an update that never restarted the panel ENDED, as the update card reads it ─────────
    # The card watched only the panel's boot id, and an update that stops BEFORE the panel stops
    # (the source unreachable, a pin it cannot verify) or holds never restarts it: the [ERROR] was
    # in data/self-update.log, and after three minutes the card said "Still working — reload the
    # page to check." The chain, run for real end to end: install.sh's own output (its die, warn and
    # ok, resolve_update_target, the caller's block, update_noop_line), run AS the installer by the
    # helper's own detached self-update, which ends the log with the exit status; then the panel's
    # own panel_update_log reads that log back.
    _uc_i = _inst.index("RED='\\033")
    _uc_out = _inst[_uc_i:_inst.index("\n", _inst.index("die()   {", _uc_i)) + 1]
    _uc_fns = "".join(_inst_shfn(_n) for _n in _ru_names) + _RU_UNSIGNED_OK

    def _uc_panel(name):
        pd = os.path.join(_fp_sb, name)
        os.makedirs(os.path.join(pd, "data"))
        return pd

    def _uc_read(pd):
        _saved = SO.PANEL_DIR
        try:
            SO.PANEL_DIR = pd
            return SO.panel_update_log()
        finally:
            SO.PANEL_DIR = _saved

    def _uc_helper_run(name, body, ref):
        pd = _uc_panel(name)
        inst = os.path.join(pd, "root-owned-install.sh")
        with open(inst, "w", encoding="utf-8") as _uc_fh:
            _uc_fh.write("#!/bin/bash\nset -euo pipefail\nSRC=''\nFROM_VER=9.9.9\nDEFAULT_BRANCH=main\n"
                         "printf '%%s %%s' \"${GIT_CONFIG_GLOBAL:-unset}\" \"${GIT_CONFIG_NOSYSTEM:-unset}\" > %s\n"
                         % _shlex_q(os.path.join(pd, "git-env")) + _uc_out + _uc_fns + body)
        probe = ("import importlib.util as u, importlib.machinery as m\n"
                 "s = u.spec_from_loader('ph', m.SourceFileLoader('ph', %r))\n"
                 "mod = u.module_from_spec(s); s.loader.exec_module(mod)\n"
                 "mod.INSTALLER_PATH = %r\n"
                 # The helper builds the installer's environment fresh (_clean_env), dropping the
                 # part's no-global-git-config pair: put it back, so the installer's git reads no
                 # /etc/gitconfig or root's ~/.gitconfig either (review 1118 T4).
                 "_env = mod._self_update_env\n"
                 "mod._self_update_env = lambda *a: dict(_env(*a), GIT_CONFIG_GLOBAL='/dev/null', "
                 "GIT_CONFIG_NOSYSTEM='1')\n"
                 "mod._self_update_detached(%r, %r, %r, '-')\n"
                 % (_helper_path, inst, pd, os.path.join(pd, "data"), ref))
        _sh_sub.run([sys.executable, "-c", probe], capture_output=True, text=True, env=_tsh_env,
                    timeout=60)
        # The run is detached, so wait for it: the exit line is the last thing written.
        _deadline = _time.time() + 60
        while _time.time() < _deadline:
            try:
                with open(os.path.join(pd, "data", "self-update.log"), encoding="utf-8") as _uc_fh:
                    if "=== installer exit" in _uc_fh.read():
                        break
            except OSError:
                pass  # not written yet: poll again
            _time.sleep(0.1)
        return _uc_read(pd)

    def _uc_show(u):
        return {k: u.get(k) for k in ("finished", "exit_code", "outcome", "reason")}, u.get("lines", [])[-4:]

    _uc_off = _fp_clone("uc-offline", _fp_a)
    _fp_git("-C", _uc_off, "remote", "set-url", "origin", "file://" + os.path.join(_fp_sb, "gone"))
    _uc = _uc_helper_run("uc-failed", "PANEL_DIR=%s\n%supdate_noop_line\n" % (_shlex_q(_uc_off), _fp_ci_blk), "-")
    try:
        with open(os.path.join(_fp_sb, "uc-failed", "git-env"), encoding="utf-8") as _uc_fh:
            _uc_genv = _uc_fh.read()
    except OSError as _uc_e:
        _uc_genv = repr(_uc_e)
    eq("self-update card: the helper route's installer runs git with no global or system config, as the rest "
       "of this part does", _uc_genv, "/dev/null 1")
    check("self-update card: an update that STOPS before the panel restarts is read as failed, with "
          "install.sh's own [ERROR] as the reason (helper route)",
          _uc.get("finished") is True and _uc.get("exit_code") == 1 and _uc.get("outcome") == "failed"
          and _uc.get("reason") == ("Couldn't reach the update source (offline, or a private repo "
                                    "without credentials). Nothing was changed.")
          and _uc.get("lines", [""])[0] == "=== panel self-update ==="
          and _uc.get("lines", [""])[-1] == "=== installer exit 1 ===",
          repr(_uc_show(_uc)))
    _uc = _uc_helper_run("uc-held", "PANEL_DIR=%s\n%supdate_noop_line\nexit 0\n" % (
        _shlex_q(_fp_clone("uc-held-co", _fp_a)), _fp_ci_blk), _fp_e)
    check("self-update card: an update that HOLDS is read as held — exit 0, and the reason is "
          "install.sh's 'Not updated' line naming the pin",
          _uc.get("exit_code") == 0 and _uc.get("outcome") == "held"
          and _uc.get("reason") == ("Not updated: held at %s, because the pinned commit %s could not "
                                    "be verified on main. The panel was left running." % (_fp_a[:10], _fp_e)),
          repr(_uc_show(_uc)))
    _uc = _uc_helper_run("uc-current", "PANEL_DIR=%s\n%supdate_noop_line\nexit 0\n" % (
        _shlex_q(_fp_clone("uc-cur-co", _fp_t)), _fp_ci_blk), _fp_t)
    check("self-update card: ...an update with nothing to install is read as current (positive control)",
          _uc.get("exit_code") == 0 and _uc.get("outcome") == "current"
          and (_uc.get("reason") or "").startswith("Already up to date (version 9.9.9)"),
          repr(_uc_show(_uc)))
    _uc = _uc_helper_run("uc-killed", "kill -TERM $$\n", "-")
    check("self-update card: ...and an installer ended by a signal reads as failed with the shell's "
          "status for it (143), not as still running",
          _uc.get("exit_code") == 143 and _uc.get("outcome") == "failed",
          repr(_uc_show(_uc)))
    # The per-user path has no helper: _launch_installer writes a wrapper script and hands it to
    # systemd-run. Run the wrapper it wrote, for real, over the same early stop.
    _uc_pd = _uc_panel("uc-wrapper")
    with open(os.path.join(_uc_pd, "install.sh"), "w", encoding="utf-8") as _uc_fh:
        _uc_fh.write("#!/bin/bash\nset -euo pipefail\nSRC=''\nFROM_VER=9.9.9\nDEFAULT_BRANCH=main\n"
                     + _uc_out + _uc_fns + "PANEL_DIR=%s\n%s" % (_shlex_q(_uc_off), _fp_ci_blk))
    # The previous run's log, ending in ITS exit line: the card must never read it as this run's.
    with open(os.path.join(_uc_pd, "data", "self-update.log"), "w", encoding="utf-8") as _uc_fh:
        _uc_fh.write("=== panel self-update ===\n\033[0;31m[ERROR]\033[0m an OLD run's failure\n"
                     "=== installer exit 1 ===\n")
    _uc_launch = {}
    _uc_saved = (SO.PANEL_DIR, SO._is_system_service, SO._helper_present, SO.subprocess,
                 SO._run_verb)

    def _uc_fake_run(argv, *a, **k):
        _uc_launch.setdefault("argv", argv)
        _uc_launch.setdefault("old log gone", not os.path.exists(
            os.path.join(_uc_pd, "data", "self-update.log")))
        return type("R", (), {"returncode": 0, "stderr": "", "stdout": ""})()

    def _uc_fake_verb(verb, args, **k):
        _uc_launch.setdefault("verb", verb)
        _uc_launch.setdefault("helper: old log gone", not os.path.exists(
            os.path.join(_uc_pd, "data", "self-update.log")))
        return "UPDATE_STARTED", "", 0

    try:
        SO.PANEL_DIR = _uc_pd
        SO._is_system_service = lambda: False
        SO._helper_present = lambda: False
        SO.subprocess = _R20dOver(_uc_saved[3], run=_uc_fake_run)     # its own handle (review 1015a)
        _uc_ok = SO._launch_installer(target_ref="", branch="")
        # ...and the helper route, with a stale log planted again.
        with open(os.path.join(_uc_pd, "data", "self-update.log"), "w", encoding="utf-8") as _uc_fh:
            _uc_fh.write("=== installer exit 1 ===\n")
        SO._is_system_service = lambda: True
        SO._helper_present = lambda: True
        SO._run_verb = _uc_fake_verb
        _uc_ok_h = SO._launch_installer(target_ref="", branch="")
    finally:
        (SO.PANEL_DIR, SO._is_system_service, SO._helper_present, SO.subprocess,
         SO._run_verb) = _uc_saved
    check("self-update card: both launchers remove the PREVIOUS run's log before starting this one, so "
          "its exit line is never read as this run's",
          _uc_ok[0] is True and _uc_ok_h[0] is True and _uc_launch.get("old log gone") is True
          and _uc_launch.get("helper: old log gone") is True and _uc_launch.get("verb") == "panel-self-update",
          repr((_uc_ok, _uc_ok_h, _uc_launch)))
    _uc_wrapper = (_uc_launch.get("argv") or [""])[-1]
    _uc_w = _sh_sub.run(["bash", _uc_wrapper], capture_output=True, text=True, env=_tsh_env, timeout=120)
    _uc = _uc_read(_uc_pd)
    check("self-update card: ...and the wrapper the per-user path runs ends the log with the exit "
          "status, read as the same failure, with the same reason",
          _uc_wrapper.endswith("self-update.sh") and _uc.get("exit_code") == 1
          and _uc.get("outcome") == "failed"
          and _uc.get("reason") == ("Couldn't reach the update source (offline, or a private repo "
                                    "without credentials). Nothing was changed.")
          and "OLD run" not in " ".join(_uc.get("lines", [])),
          "wrapper %r rc=%s; %r" % (_uc_wrapper, _uc_w.returncode, _uc_show(_uc)))
    # The last line of the caller's no-op branch is update_noop_line's, right before its exit 0.
    # Anchored on install_gamedig, the root-owned piece the branch refreshes before it (gamedig's
    # own checks hold that it is there), and on the systemd unit's refresh between the two: their
    # output must come BEFORE the line the card reads last.
    _uc_noop_tail = ("        # A hold is NOT \"up to date\": the pinned commit was not installed (see "
                     "update_noop_line).\n        update_noop_line\n        exit 0\n    fi\n")
    _uc_noop_at = _inst.find(_uc_noop_tail)
    check("install.sh: the update's no-op branch ends on update_noop_line, then exit 0",
          _uc_noop_at > 0
          and -1 < _inst.rfind("        install_gamedig\n", 0, _uc_noop_at)
          < _inst.rfind("        ensure_service_unit\n", 0, _uc_noop_at)
          and _uc_noop_at - _inst.rfind("        install_gamedig\n", 0, _uc_noop_at) < 900,
          "update_noop_line is not what the no-op branch ends on")

    # The panel's update check, for real against a clone at A. The tip and the merge are still being
    # verified; the pull request's commits carry their PR runs' state, or none ("unknown" — which
    # the walk no longer accepts, and stops at; none of them is on the first-parent line walked).
    _fp_so = _fp_clone("panel", _fp_a)
    _fp_saved = (SO.PANEL_DIR, SO._tracked_branch, SO._remote_ci_state)
    _fp_env_saved = {_k: os.environ.get(_k) for _k in ("GIT_CONFIG_GLOBAL", "GIT_CONFIG_NOSYSTEM")}
    try:
        os.environ["GIT_CONFIG_GLOBAL"], os.environ["GIT_CONFIG_NOSYSTEM"] = os.devnull, "1"
        SO.PANEL_DIR = _fp_so
        SO._tracked_branch = lambda: "main"
        _fp_ci = {_fp_t: "pending", _fp_m: "pending", _fp_side[1]: "pending", _fp_side[2]: "pending"}
        _fp_asked = []
        SO._remote_ci_state = lambda sha: (_fp_asked.append(sha), _fp_ci.get(sha, "unknown"))[1]

        def _fp_status():
            try:
                _st = SO._compute_update_status()
            except Exception as _fp_ex:
                _st = {"raised": repr(_fp_ex)}
            return _st, {k: _st.get(k) for k in ("update_available", "target_sha", "behind_tip",
                                                 "newer_unverified", "fetched", "raised")}

        _fp_st, _fp_show = _fp_status()
        check("update status: a commit main reaches only through a merge is never offered, and "
              "main's own line is what is counted",
              _fp_premise and _fp_st.get("update_available") is False
              and _fp_st.get("target_sha") not in _fp_side and _fp_st.get("behind_tip") == 2,
              "premise=%s; E=%s T=%s M=%s got %r" % (_fp_premise, _fp_e[:7], _fp_t[:7], _fp_m[:7],
                                                     _fp_show))
        _fp_ci[_fp_m] = "passing"
        _fp_st, _fp_show = _fp_status()
        check("update status: ...while the merge commit, once verified, is (positive control)",
              _fp_st.get("update_available") is True and _fp_st.get("target_sha") == _fp_m
              and _fp_st.get("behind_tip") == 2 and _fp_st.get("newer_unverified") == 1,
              "M=%s got %r" % (_fp_m[:7], _fp_show))
        # After the FOXTROT (the fixture above): a panel on S1, main at X. The first-parent walk from
        # S1 lists X and O1, and O1 does not contain S1 — install.sh holds rather than move there, so
        # offering it was an "Update available" that could never install. With X in CI, nothing is
        # offered; once X passes, X is.
        SO.PANEL_DIR = _fx_clone("fx-panel", _fx_s1)
        _fp_ci = {_fx_x: "pending", _fx_o1: "passing"}
        del _fp_asked[:]
        _fp_st, _fp_show = _fp_status()
        # ...and GitHub is not even asked about O1: each ask is one anonymous request of the 60 an
        # hour, and the whole other branch is on this walk while the merge is in CI.
        check("update status: after a foxtrot push, a commit that does not contain the running one "
              "costs no CI lookup",
              _fx_side_premise and _fx_o1 not in _fp_asked and _fx_x in _fp_asked,
              "asked=%r" % [_a[:7] for _a in _fp_asked])
        check("update status: after a foxtrot push, a verified commit that does not contain the "
              "running one (it would move the panel sideways) is not offered",
              _fx_side_premise and _fp_st.get("update_available") is False
              and _fp_st.get("target_sha") != _fx_o1,
              "premise=%s; X=%s O1=%s got %r" % (_fx_side_premise, _fx_x[:7], _fx_o1[:7], _fp_show))
        _fp_ci[_fx_x] = "passing"
        _fp_st, _fp_show = _fp_status()
        check("update status: ...while the merge that does contain it is, once verified (positive "
              "control)",
              _fp_st.get("update_available") is True and _fp_st.get("target_sha") == _fx_x,
              "X=%s got %r" % (_fx_x[:7], _fp_show))
        # ...and a panel on a LOCAL commit is offered O1 as before: install.sh resets such a
        # checkout to the pin, so for it O1 is an update that installs.
        _fx_ploc = _fx_clone("fx-panel-local", _fx_s1)
        _fp_git("-C", _fx_ploc, "commit", "-q", "--allow-empty", "-m", "a local commit")
        SO.PANEL_DIR = _fx_ploc
        _fp_ci[_fx_x] = "pending"
        _fp_st, _fp_show = _fp_status()
        check("update status: ...and a panel on a local commit off main is still offered it "
              "(positive control)",
              _fp_st.get("update_available") is True and _fp_st.get("target_sha") == _fx_o1,
              "O1=%s got %r" % (_fx_o1[:7], _fp_show))
    finally:
        (SO.PANEL_DIR, SO._tracked_branch, SO._remote_ci_state) = _fp_saved
        for _k, _v in _fp_env_saved.items():
            if _v is None:
                os.environ.pop(_k, None)
            else:
                os.environ[_k] = _v
finally:
    _shutil.rmtree(_fp_sb, ignore_errors=True)

# ── a tracked branch that was FORCE-pushed upstream still updates ─────────────────────────────
# Both fetches name their destination, so the '+' is what lets a rebased branch move its
# remote-tracking ref: without it git refuses the non-fast-forward, the fetch fails, and the
# update stops on "Couldn't reach the update source" while the card says the same. (The old
# destination-less fetch rode the clone's configured `+refs/heads/*` refspec.)
_fo_sb = _tempfile.mkdtemp(prefix="forcepush-")
try:
    _fo_up = os.path.join(_fo_sb, "up")

    def _fo_git(*a):
        return _sh_sub.run(["git", *a], capture_output=True, text=True, env=_tsh_env).stdout.strip()

    _fo_git("init", "-q", "-b", "main", _fo_up)
    with open(os.path.join(_fo_up, "f"), "w") as _fo_f:
        _fo_f.write("a\n")
    _fo_git("-C", _fo_up, "add", "f")
    _fo_git("-C", _fo_up, "commit", "-q", "-m", "A")
    _fo_git("-C", _fo_up, "checkout", "-q", "-b", "dev")
    _fo_git("-C", _fo_up, "commit", "-q", "--allow-empty", "-m", "D1")
    _fo_d1 = _fo_git("-C", _fo_up, "rev-parse", "HEAD")
    _fo_git("-C", _fo_up, "checkout", "-q", "main")
    _fo_co, _fo_so = os.path.join(_fo_sb, "co"), os.path.join(_fo_sb, "so")
    _fo_git("clone", "-q", "file://" + _fo_up, _fo_co)
    _fo_git("clone", "-q", "file://" + _fo_up, _fo_so)
    _fo_git("-C", _fo_up, "branch", "-q", "-f", "dev", "main")
    _fo_git("-C", _fo_up, "checkout", "-q", "dev")
    _fo_git("-C", _fo_up, "commit", "-q", "--allow-empty", "-m", "D1' (dev rebased)")
    _fo_new = _fo_git("-C", _fo_up, "rev-parse", "HEAD")
    _fo_git("-C", _fo_up, "checkout", "-q", "main")
    # The premise: both clones hold dev at D1, and the new tip does not descend from it.
    _fo_nonff = (_sh_sub.run(["git", "-C", _fo_up, "merge-base", "--is-ancestor", _fo_d1, _fo_new],
                             env=_tsh_env).returncode == 1
                 and _fo_git("-C", _fo_co, "rev-parse", "refs/remotes/origin/dev") == _fo_d1
                 and _fo_git("-C", _fo_so, "rev-parse", "refs/remotes/origin/dev") == _fo_d1)
    _fo_r = _sh_sub.run(["bash", "-c", "set -euo pipefail\nSRC=''\nPANEL_DIR=%s\nDEFAULT_BRANCH=dev\n%s"
                         "resolve_update_target\necho \"TARGET=${TARGET_SHA}\"\n"
                         % (_shlex_q(_fo_co), _ru_fn)],
                        capture_output=True, text=True, env=dict(_tsh_env, PANEL_UPDATE_REF=""))
    check("install.sh: a tracked branch that was force-pushed updates to its new tip",
          _fo_nonff and _fo_r.stdout.strip().rpartition("TARGET=")[2] == _fo_new,
          "non-ff=%s rc=%s out=%r err=%r" % (_fo_nonff, _fo_r.returncode, _fo_r.stdout[-120:],
                                             _fo_r.stderr[-200:]))
    _fo_saved = (SO.PANEL_DIR, SO._tracked_branch, SO._remote_ci_state)
    _fo_env_saved = {_k: os.environ.get(_k) for _k in ("GIT_CONFIG_GLOBAL", "GIT_CONFIG_NOSYSTEM")}
    try:
        os.environ["GIT_CONFIG_GLOBAL"], os.environ["GIT_CONFIG_NOSYSTEM"] = os.devnull, "1"
        SO.PANEL_DIR, SO._tracked_branch = _fo_so, (lambda: "dev")
        SO._remote_ci_state = lambda sha: "passing"
        try:
            _fo_st = SO._compute_update_status()
        except Exception as _fo_e:
            _fo_st = {"raised": repr(_fo_e)}
        check("update status: ...and the card sees that new tip, not 'couldn't reach the source'",
              _fo_nonff and _fo_st.get("fetched") is not False and _fo_st.get("target_sha") == _fo_new,
              repr({k: _fo_st.get(k) for k in ("fetched", "target_sha", "message", "raised")}))
    finally:
        (SO.PANEL_DIR, SO._tracked_branch, SO._remote_ci_state) = _fo_saved
        for _k, _v in _fo_env_saved.items():
            if _v is None:
                os.environ.pop(_k, None)
            else:
                os.environ[_k] = _v
finally:
    _shutil.rmtree(_fo_sb, ignore_errors=True)

# ── ...and the update's CALLER prints the reason resolve_update_target gives ─────────────────────
_rc_i = _inst.index('    CURRENT_SHA=""; TARGET_SHA=""; RESOLVE_ERR=""\n    if ! resolve_update_target; then\n')
_rc_blk = _inst[_rc_i:_inst.index("\n    fi\n", _rc_i) + len("\n    fi\n")]


def _rc_run(err):
    return _sh_sub.run(["bash", "-c", "set -euo pipefail\ndie() { echo \"DIE $*\"; exit 1; }\n"
                        "resolve_update_target() { RESOLVE_ERR=%s; return 1; }\n%secho CONTINUED\n"
                        % (_shlex_q(err), _rc_blk)], capture_output=True, text=True).stdout


_rc_a = _rc_run("The fetch left no refs/remotes/origin/main to compare this checkout against.")
_rc_b = _rc_run("")
check("install.sh: an update with no remote-tracking ref stops with THAT reason, not 'couldn't reach'",
      "DIE The fetch left no refs/remotes/origin/main" in _rc_a and "Couldn't reach" not in _rc_a
      and "CONTINUED" not in _rc_a, _rc_a[-300:])
check("install.sh: ...while a fetch that failed still says it couldn't reach the source",
      "DIE Couldn't reach the update source" in _rc_b and "CONTINUED" not in _rc_b, _rc_b[-300:])

# ── the admin's 2FA reset must be VISIBLE, not just present ──────────────────────────────────
# The switch lives in the Edit User modal and used to sit in a `display:none` block that JS
# revealed only for an account that already had 2FA on. Correct, and undiscoverable: an admin
# opening the dialog to reset someone's second factor saw an empty section and no way to tell an
# inapplicable feature from an absent one. It is rendered disabled with a reason instead.
#
# Matched INSIDE the tag (`id="eu-2fa-block" ... display:none`), not anywhere in the file — the
# comment above that div explains the old behaviour and would satisfy a looser search. Same trap
# the deploy gate hit.
_mu_html = open(os.path.join(_root, "panel", "templates", "manage_users.html"), encoding="utf-8").read()
# Every way a tag starts hidden: strict CSP forbids style="display:none", so the panel hides a tag at
# render time with data-start-hidden (panel.css), the hidden attribute or Bootstrap's d-none.
# The whole opening tag is read, so an attribute before the id counts as one after it; aria-hidden
# only hides from assistive technology and is not a hidden tag.
# The id itself, not data-id=; Bootstrap's visually-hidden, collapse and invisible hide it too (only
# aria-hidden is excluded, by the lookbehind).
_R30T_TAG = r'<[a-z]+\b[^>]*(?<![-\w])id="eu-2fa-block"[^>]*>'
_R30T_HIDDEN = (r'data-start-hidden|(?<!aria-)(?<![\w])(?:visually-)?hidden\b|\bd-none\b|display\s*:\s*none'
                r'|visibility\s*:\s*hidden|\bcollapse\b|\binvisible\b')


def _r30t_hidden(html):
    """Whether the eu-2fa-block tag starts hidden; None when there is no such tag."""
    tag = re.search(_R30T_TAG, html)
    return None if tag is None else bool(re.search(_R30T_HIDDEN, tag.group(0)))


check("users page: the 2FA reset control is not hidden at render time",
      _r30t_hidden(_mu_html) is False,
      "the block starts hidden again (or is gone) — an admin looking for the 2FA reset finds nothing")
eq("users page: ...the test reads data-start-hidden, hidden, d-none, display:none, visually-hidden, collapse and "
   "invisible before or after the id, and not a plain tag or aria-hidden (control)",
   [_r30t_hidden(_t % _a) for _t in ('<div id="eu-2fa-block" %s>', '<div %s id="eu-2fa-block">') for _a in
    ("data-start-hidden", "hidden", 'class="d-none"', 'style="display: none"', 'class="visually-hidden"',
     'class="collapse"', 'class="invisible"', 'role="group"', 'aria-hidden="true"')],
   [True, True, True, True, True, True, True, False, False] * 2)
eq("users page: ...it reads the tag whose id is the block, not an earlier data-id= naming it (control)",
   _r30t_hidden('<span data-id="eu-2fa-block" class="d-none"></span><div id="eu-2fa-block">'), False)
_mu_js = open(os.path.join(_root, "panel", "static", "js", "manage_users.js"), encoding="utf-8").read()
check("users page: ...and the script disables it rather than hiding it",
      "box.disabled = !u.totp_enabled" in _mu_js,
      "nothing marks the switch inert for an account with no 2FA, so it would post a no-op")
# The superadmin switch is rendered only for a superadmin (add_user refuses the grant from anyone
# else and loses the whole form doing it), so the populate step must survive its absence. An
# unguarded `getElementById('eu-superadmin').checked` throws, and EVERYTHING after it in that
# function — the active switch, the 2FA reset, the password reset, and the modal's own .show() —
# never runs: the Edit dialog would simply not open for a delegated user admin.
check("users page: the edit dialog survives the superadmin switch not being rendered",
      re.search(r"getElementById\('eu-superadmin'\)\s*;", _mu_js) is not None
      and "if (euSuper)" in _mu_js,
      "the lookup is dereferenced unguarded, so removing the control breaks the whole dialog")

# ── exactly ONE handler per socket event ──────────────────────────────────────────────────────
# flask-socketio does not chain handlers. python-socketio's BaseServer.on ends in
# `self.handlers[namespace][event] = handler`, so a second @socketio.on("disconnect") REPLACES the
# first and the first never runs again — no warning, no error, and nothing in the app's own tests
# noticed.
#
# It happened: the host terminal added its own disconnect handler and deleted the console's viewer
# cleanup. A browser that closed would have stayed in _console_viewers forever, with the poller
# still SSH-ing `stat -c%s` at the host on its behalf, for every console ever opened. Caught by
# reading the library, not by the suite, which is why this check exists.
#
# Parsed, not grepped. The first version of this gate searched the source text and failed on the
# comment you are reading — the same way the deploy gate matched `cd ~/linuxgsm-panel` quoted in
# its own explanation. A decorator is an AST node; prose is not.
import ast as _ast6

_sock_handlers = {}          # event -> [(relpath, funcname), ...]
_sock_fns = {}               # (relpath, event) -> the FunctionDef node
for _sf in sorted(glob.glob(os.path.join(_root, "panel", "**", "*.py"), recursive=True)):
    _rel6 = os.path.relpath(_sf, _root)
    for _node in _ast6.walk(_ast6.parse(open(_sf, encoding="utf-8").read())):
        if not isinstance(_node, (_ast6.FunctionDef, _ast6.AsyncFunctionDef)):
            continue
        for _dec in _node.decorator_list:
            if not (isinstance(_dec, _ast6.Call) and isinstance(_dec.func, _ast6.Attribute)
                    and _dec.func.attr == "on"
                    and isinstance(_dec.func.value, _ast6.Name)
                    and _dec.func.value.id == "socketio"):
                continue
            if _dec.args and isinstance(_dec.args[0], _ast6.Constant) \
                    and isinstance(_dec.args[0].value, str):
                _ev = _dec.args[0].value
                _sock_handlers.setdefault(_ev, []).append((_rel6, _node.name))
                _sock_fns[(_rel6, _ev)] = _node

_dupe_ev = {k: v for k, v in _sock_handlers.items() if len(v) > 1}
check("socket: no event has two handlers (the second would silently replace the first)",
      not _dupe_ev,
      "registered twice: " + "; ".join(
          f"{k} -> " + ", ".join(f"{fn}() in {f}" for f, fn in v) for k, v in _dupe_ev.items())
      + " — flask-socketio keeps one handler per event, so the earlier one is now dead code")
check("socket: the app has a disconnect handler at all",
      "disconnect" in _sock_handlers,
      "nothing cleans up per-socket state when a browser goes away")

# ...and that the one handler still runs everyone's cleanup, not just its own.
_disc_where = _sock_handlers.get("disconnect", [(None, None)])[0]
_disc_fn = _sock_fns.get((_disc_where[0], "disconnect"))
check("socket: the disconnect handler runs the registered hooks",
      _disc_fn is not None and any(
          isinstance(n, _ast6.Call) and getattr(n.func, "attr", getattr(n.func, "id", None))
          == "run_disconnect_hooks" for n in _ast6.walk(_disc_fn)),
      f"the sole disconnect handler ({_disc_where[1]} in {_disc_where[0]}) does not call "
      "socket_hooks, so the terminal never tears its shell down when a browser closes")
check("socket: the terminal does not register a disconnect handler of its own",
      not any(f == "panel/routes/host_terminal.py" for f, _ in _sock_handlers.get("disconnect", [])),
      "the terminal registered a disconnect handler again — that deletes the console's")
_tsrc6 = _modsrc("panel/routes/host_terminal.py")
check("socket: ...it registers a hook instead",
      any(isinstance(n, _ast6.Call)
          and getattr(n.func, "attr", getattr(n.func, "id", None)) == "add_disconnect_hook"
          for n in _ast6.walk(_ast6.parse(_tsrc6))),
      "nothing tears the shell down when a browser closes without sending term_close")

# One hook raising must not skip the hooks after it: a leaked shell is no reason to leak a console
# viewer too.
import importlib as _il6
_hooks_mod = _il6.import_module("panel.ops.socket_hooks")
_seen6 = []
# Put back below: left registered, the raising lambda and _second_hook ran on every later socket
# disconnect in the run (a traceback each time). _hooks is keyed (module, qualname) since #416, so
# the cleanup is checked as the whole table being what it was, not by looking for one key.
_hooks_saved6 = dict(_hooks_mod._hooks)


def _second_hook(sid):
    _seen6.append(sid)


# In a finally (review 1123): if run_disconnect_hooks ever lets the raise through, the part stops here,
# and the raising hook must not stay registered for every later part's disconnects.
try:
    _hooks_mod.add_disconnect_hook(lambda sid: (_ for _ in ()).throw(RuntimeError("boom")))
    _hooks_mod.add_disconnect_hook(_second_hook)
    _hooks_mod.run_disconnect_hooks("sid-1")
    check("socket: a hook that raises does not stop the ones after it", _seen6 == ["sid-1"],
          f"the second hook did not run: {_seen6}")
    _hooks_mod.add_disconnect_hook(_second_hook)          # same function, registered twice
    _seen6.clear()
    _hooks_mod.run_disconnect_hooks("sid-2")
    check("socket: registering the same hook twice does not run it twice", _seen6 == ["sid-2"],
          f"ran {len(_seen6)} times: {_seen6}")
finally:
    _hooks_mod._hooks.clear()
    _hooks_mod._hooks.update(_hooks_saved6)
check("socket: (cleanup) the hooks registered above are gone again",
      _hooks_mod._hooks == _hooks_saved6,
      "left: %r" % sorted(set(_hooks_mod._hooks) - set(_hooks_saved6), key=repr))

# ── a closed browser must take the shell with it, even when SIGHUP is ignored ─────────────────
# The teardown sent one SIGHUP to the process group and moved on. An ignored signal disposition
# survives fork AND execve, so when the panel process itself ignores SIGHUP — which is what
# `nohup` does, and what anything started from such a shell inherits — killpg reported success
# having done nothing, and every closed browser tab left an `ssh -tt` to the remote host running
# for good. Found on the real VPS: the ssh was still there minutes after the socket dropped, and
# /proc/<pid>/status showed SigIgn bit 0 set on both the panel and the ssh.
#
# The child here ignores SIGHUP *and* SIGTERM, so nothing short of the full escalation ends it.
import logging as _lg6
import pty as _pty6
import subprocess as _sp6
import threading as _th6

_tsmod = _il6.import_module("panel.ops.terminal_session")
_stubborn = ("import signal, sys, time\n"
             "signal.signal(signal.SIGHUP, signal.SIG_IGN)\n"
             "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
             "sys.stdout.write('ready\\n'); sys.stdout.flush()\n"
             "time.sleep(120)\n")
_m6, _s6 = _pty6.openpty()
_proc6 = _sp6.Popen([sys.executable, "-c", _stubborn], stdin=_s6, stdout=_s6, stderr=_s6,
                    start_new_session=True)
os.close(_s6)
_sess6 = _tsmod.Session("unit-sid", "unit", lambda sid, d: None, lambda sid, r: None)
_sess6._fd = _m6
_sess6._proc = _proc6
# Wait for the child to SAY it has installed the handlers, rather than sleeping and hoping — a
# race here would make this test pass for the wrong reason on a loaded machine.
import select as _sel6
_ready6, _t0_6 = b"", _time.time()
while b"ready" not in _ready6 and _time.time() - _t0_6 < 10:
    if _sel6.select([_m6], [], [], 0.2)[0]:
        _ready6 += os.read(_m6, 1024)
check("terminal: the stubborn child announced itself (the next checks are not vacuous)",
      b"ready" in _ready6, "child never printed ready: %r" % (_ready6,))
_sess6._pump = _th6.Thread(target=_tsmod._pump_fd, args=(_sess6,), daemon=True, name="unit-pump")
_sess6._pump.start()

# Capture what the teardown logs: if the pump had to be overruled it says so, and that is the
# descriptor race this ordering exists to avoid.
class _Cap6(_lg6.Handler):
    def __init__(self): _lg6.Handler.__init__(self); self.msgs = []
    def emit(self, rec): self.msgs.append(rec.getMessage())


_cap6 = _Cap6()
_lg6.getLogger("panel.terminal").addHandler(_cap6)
# WHICH thread closes the pty master is the whole point, so record it. Asserting only that the fd
# ends up None cannot tell the two apart: the caller closing it early also sets None, and that
# version of this check passed against the very bug it was written for.
_closed_by6 = []
_real_close6 = os.close


def _spy_close6(fd):
    if fd == _m6:
        _closed_by6.append(_th6.current_thread().name)
    return _real_close6(fd)


os.close = _spy_close6
try:
    _sess6.close("unit test")
finally:
    os.close = _real_close6
    _lg6.getLogger("panel.terminal").removeHandler(_cap6)
_t0_6 = _time.time()
while _proc6.poll() is None and _time.time() - _t0_6 < 5:
    _time.sleep(0.05)
check("terminal: close() kills a child that ignores SIGHUP and SIGTERM",
      _proc6.poll() is not None,
      "the process outlived close() — a closed browser tab leaks an ssh to the remote host, one "
      "more every time anyone opens a terminal")
check("terminal: ...and does not report success without checking",
      not any("survived SIGKILL" in m for m in _cap6.msgs),
      "teardown logged that the process outlived SIGKILL: %r" % (_cap6.msgs,))
check("terminal: the pump closes its own descriptor (idle pump)",
      _closed_by6[:1] == ["unit-pump"],
      "the pty master was closed by %r while the pump thread was still select()ing on it — that "
      "descriptor number is immediately reusable, so the pump can wake on another session's "
      "socket and write its bytes into this browser (log: %r)" % (_closed_by6, _cap6.msgs))
check("terminal: ...and exactly once",
      len(_closed_by6) == 1,
      "the pty master was closed %d times (%r) — a second close can land on a descriptor number "
      "something else has already been given" % (len(_closed_by6), _closed_by6))
if _proc6.poll() is None:
    _proc6.kill()


# ── ...and when the pump is BUSY, which is the case the join exists for ───────────────────────
# The check above passes with the join deleted: an idle pump is already out of select() by the
# time the caller gets to the descriptor, so it wins the race on its own. The case that matters is
# a pump stuck inside _emit — socketio.emit to a browser that has stopped reading — because that
# is when the caller would close a descriptor the pump is about to use again. So block the pump on
# an event the test controls and release it mid-teardown.
_gate6 = _th6.Event()
_in_emit6 = _th6.Event()


def _slow_out6(sid, data):
    _in_emit6.set()
    _gate6.wait(timeout=10)


_chatty6 = ("import sys, time\n"
            "while True:\n"
            "    sys.stdout.write('x' * 64 + '\\n'); sys.stdout.flush(); time.sleep(0.02)\n")
_m7, _s7 = _pty6.openpty()
_proc7 = _sp6.Popen([sys.executable, "-c", _chatty6], stdin=_s7, stdout=_s7, stderr=_s7,
                    start_new_session=True)
os.close(_s7)
_sess7 = _tsmod.Session("unit-sid-2", "unit2", _slow_out6, lambda sid, r: None)
_sess7._fd = _m7
_sess7._proc = _proc7
_sess7._pump = _th6.Thread(target=_tsmod._pump_fd, args=(_sess7,), daemon=True, name="unit-pump2")
_sess7._pump.start()
check("terminal: the busy pump really is stuck in _emit (the next check is not vacuous)",
      _in_emit6.wait(timeout=10), "the pump never reached the output callback")

_closed_by7 = []
_real_close7 = os.close


def _spy_close7(fd):
    if fd == _m7:
        _closed_by7.append(_th6.current_thread().name)
    return _real_close7(fd)


# Released while the teardown is waiting on the pump: with the join this lets the pump retire and
# close its own descriptor, without it the caller has already closed it.
_th6.Timer(0.2, _gate6.set).start()
os.close = _spy_close7
try:
    _sess7.close("unit test")
finally:
    os.close = _real_close7
check("terminal: a BUSY pump still closes its own descriptor, not the caller",
      _closed_by7[:1] == ["unit-pump2"],
      "the pty master was closed by %r while the pump was still inside the output callback and "
      "would go on to read that descriptor number again" % (_closed_by7,))
_gate6.set()
if _proc7.poll() is None:
    _proc7.kill()

# ── the opt-in host-terminal sudo grant, RUN rather than read ─────────────────────────────────
# The operator asked for sudo in the terminal that PROMPTS for a password, which is a different
# thing from the NOPASSWD grants everywhere else in this file: a compromised panel holds no secret
# that a password-required rule turns into root. That distinction is one word (`NOPASSWD:`) in one
# line, so it is checked by running the writer and reading what it actually produced, not by
# grepping the script for the word.
#
# The function is extracted from install.sh and executed with the sudoers directory pointed at a
# temp dir — the same shape as the snapshot/rollback checks above, which exist because a
# reimplementation would pass whatever install.sh happens to say.
_inst6 = open(os.path.join(_root, "install.sh"), encoding="utf-8").read()
_fn_i6 = _inst6.find("write_terminal_sudo_grant() {")
_fn_j6 = _inst6.find("\n}\n", _fn_i6)
check("install.sh: write_terminal_sudo_grant is where this gate expects it",
      _fn_i6 != -1 and _fn_j6 > _fn_i6, "start=%d end=%d" % (_fn_i6, _fn_j6))
check("install.sh: ...and it writes its OWN sudoers file, not the narrow grant's",
      "/etc/sudoers.d/00-linuxgsm-panel-terminal" in _inst6[_fn_i6:_fn_j6 + 3],
      "the terminal grant does not name a separate file — writing into "
      "/etc/sudoers.d/linuxgsm-panel would be erased by the next self-update, and would put a "
      "general rule in the file the narrow-grant gates guard")

# ...and it must sort BEFORE the narrow grant. sudo reads /etc/sudoers.d in lexical order and the
# LAST matching rule wins, so a general `ALL=(ALL) ALL` in a later-sorting file overrides the
# narrow grant's NOPASSWD line for the helper — every privileged panel action then waits for a
# password nothing can type. Confirmed on a real host: the same two rules worked or broke purely
# by which filename sorted last. Renaming either file is enough to reintroduce it, so compare them
# the way sudo does.
_terminal_grant_name6 = "00-linuxgsm-panel-terminal"
_narrow_grant_name6 = "linuxgsm-panel"
check("install.sh: the terminal grant sorts BEFORE the narrow grant in /etc/sudoers.d",
      sorted([_terminal_grant_name6, _narrow_grant_name6])[0] == _terminal_grant_name6,
      "%r sorts after %r, so its general rule becomes the last match for the helper command and "
      "every privileged panel action starts asking for a password"
      % (_terminal_grant_name6, _narrow_grant_name6))
check("install.sh: ...and that is the name it actually writes",
      "/etc/sudoers.d/%s" % _terminal_grant_name6 in _inst6,
      "install.sh does not write /etc/sudoers.d/%s" % _terminal_grant_name6)
check("uninstall.sh: ...and the uninstaller removes that same file",
      "/etc/sudoers.d/%s" % _terminal_grant_name6
      in open(os.path.join(_root, "panel", "install", "uninstall.sh"), encoding="utf-8").read(),
      "a general sudo rule would be left naming an account that no longer exists")

_fn_src6 = _inst6[_fn_i6:_fn_j6 + 3] if _fn_j6 > _fn_i6 > -1 else ""
_sud_dir6 = _tempfile.mkdtemp(prefix="panel-tsudo-")
_grant_f6 = os.path.join(_sud_dir6, "00-linuxgsm-panel-terminal")


def _run_tsudo6(setting, pw_state="P"):
    """Run the real function with the sudoers dir redirected. Returns (rc, output)."""
    body = _fn_src6.replace("/etc/sudoers.d", _sud_dir6)
    script = (
        "set -u\n"
        "RUN_AS_ROOT=1\n"
        "PANEL_USER=paneluser\n"
        "ok(){ echo \"OK: $*\"; }\n"
        "warn(){ echo \"WARN: $*\"; }\n"
        "info(){ echo \"INFO: $*\"; }\n"
        "die(){ echo \"DIE: $*\"; exit 9; }\n"
        "visudo(){ return 0; }\n"
        # `passwd -S` prints: <user> <status> <date> ... — status P means a usable password.
        "passwd(){ echo \"paneluser %s 01/01/2020 0 99999 7 -1\"; }\n" % pw_state
        + body + "\n"
        + ("" if setting is None else "PANEL_TERMINAL_SUDO=%s\nexport PANEL_TERMINAL_SUDO\n" % setting)
        + "write_terminal_sudo_grant\n")
    r = _sh_sub.run(["bash", "-c", script], capture_output=True, text=True)
    return r.returncode, (r.stdout + r.stderr)


_rc6, _out6 = _run_tsudo6(None)
check("install.sh: with PANEL_TERMINAL_SUDO unset, nothing is written",
      _rc6 == 0 and not os.path.exists(_grant_f6),
      "an update granted the panel user general sudo without being asked: rc=%s %r" % (_rc6, _out6))

_rc6, _out6 = _run_tsudo6("1")
_granted6 = open(_grant_f6, encoding="utf-8").read().strip() if os.path.exists(_grant_f6) else ""
check("install.sh: PANEL_TERMINAL_SUDO=1 writes the grant",
      _rc6 == 0 and _granted6 != "", "rc=%s file=%r out=%r" % (_rc6, _granted6, _out6))
check("install.sh: ...and the grant REQUIRES a password (this is the whole point)",
      "NOPASSWD" not in _granted6,
      "the terminal grant is passwordless — that is NOPASSWD:ALL for the panel user, which is "
      "exactly what the narrow grant exists to avoid: %r" % (_granted6,))
check("install.sh: ...and it grants the panel user, not everyone",
      _granted6.startswith("paneluser "), "grant=%r" % (_granted6,))
check("install.sh: ...and the file is not world-readable",
      os.path.exists(_grant_f6) and (os.stat(_grant_f6).st_mode & 0o777) == 0o440,
      "mode=%o" % (os.stat(_grant_f6).st_mode & 0o777 if os.path.exists(_grant_f6) else 0))

# An account with no password can never answer the prompt, so the feature would look broken rather
# than absent. It has to say so.
_rc6, _out6 = _run_tsudo6("1", pw_state="L")
check("install.sh: ...and it warns when the account has no usable password",
      "passwd paneluser" in _out6,
      "nothing told the operator that sudo can never succeed until a password is set: %r" % (_out6,))

_rc6, _out6 = _run_tsudo6("0")
check("install.sh: PANEL_TERMINAL_SUDO=0 removes the grant again",
      _rc6 == 0 and not os.path.exists(_grant_f6),
      "rc=%s still present: %r" % (_rc6, _out6))
_shutil.rmtree(_sud_dir6, ignore_errors=True)

# ── the terminal's ssh argv cannot be turned into ssh OPTIONS ─────────────────────────────────
# An argv element that begins with `-` is read by ssh as an option, and `server.host` and
# `server.username` are stored data. This used to rest on the ROUTE rules (LINUX_USER_RE forcing
# the username to start with a letter, so `user@host` never began with a dash) — which a row
# LOADED from the database never passed through (GHSA-hh39-76g3-wxcx review, F4). Now the
# destination is _core.ssh_destination's, which REFUSES a host or login that is not a plain name,
# and it sits after `--`. Driven here with hostile hosts; tests/unit/part08.py drives the login and
# the other three ssh argvs.
_tsm6 = _il6.import_module("panel.ops.terminal_session")


class _HostileRemote6:
    username = "root"
    port = 22
    auth_method = "tailscale"

    def __init__(self, host):
        self.host = host


# _resolve_ts_host reaches for tailscale's MagicDNS domain for a bare name; stub it so this test
# asks about argv construction and nothing else (and never touches the network).
_core6 = _il6.import_module("panel.ops.ssh_manager._core")
_real_resolve6 = _core6._resolve_ts_host
_core6._resolve_ts_host = lambda srv: srv.host
try:
    _hostile6 = ["-oProxyCommand=id", "--", "-o", "-F/tmp/evil", "-E", "a b", "h;id", "h\n"]
    _bad6 = []
    for _h6 in _hostile6:
        try:
            _bad6.append((_h6, _tsm6._ssh_argv(_HostileRemote6(_h6))))
        except _core6.UnsafeSshDestination:
            pass  # refused: the outcome wanted
        except Exception as _e6:            # refused, but not by the check this is about
            _bad6.append((_h6, repr(_e6)))
    check("terminal: a hostile remote host is refused — never handed to ssh", not _bad6,
          "built an argv (or failed some other way) for: %r" % (_bad6,))
    _good6 = []
    for _h6 in ("1.2.3.4", "box.ts.net", "fd7a:115c:a1e0::1"):
        _argv6 = _tsm6._ssh_argv(_HostileRemote6(_h6))
        # Everything after `--` is data to ssh, and the destination is the last element.
        if _argv6[0] != "ssh" or _argv6[-2:] != ["--", "root@" + _h6]:
            _good6.append(_argv6)
    check("terminal: ...while a plain host still gets its argv, the destination after `--`",
          not _good6, "argv(s): %r" % (_good6,))
    # The port is stringified through int(), so a non-numeric port cannot add an argument either.
    _p6 = _HostileRemote6("box.ts.net")
    _p6.port = "22; rm -rf /"
    try:
        _tsm6._ssh_argv(_p6)
        _port_safe6 = False
    except (TypeError, ValueError):
        _port_safe6 = True
    check("terminal: ...and a non-numeric port is rejected rather than passed through",
          _port_safe6, "a port that is not a number reached the ssh command line")
finally:
    _core6._resolve_ts_host = _real_resolve6

# ── the local shell comes from the ACCOUNT, not the environment ───────────────────────────────
# It read os.environ["SHELL"], which systemd does not set — so a root install always took the
# /bin/bash fallback whatever shell the account had. And a --system account may legitimately have
# /usr/sbin/nologin, which spawns a terminal that prints one line and exits.
import pwd as _pwd6
_real_getpw6 = _pwd6.getpwuid


class _FakePw6:
    def __init__(self, sh): self.pw_shell = sh


try:
    _pwd6.getpwuid = lambda uid: _FakePw6("/usr/sbin/nologin")
    check("terminal: a nologin account falls back to a real shell",
          _tsm6._login_shell() == "/bin/bash",
          "the terminal would spawn nologin: %r" % (_tsm6._login_shell(),))
    _pwd6.getpwuid = lambda uid: _FakePw6("/bin/zsh")
    check("terminal: ...and an ordinary account gets its own shell",
          _tsm6._login_shell() == "/bin/zsh", "got %r" % (_tsm6._login_shell(),))
    _pwd6.getpwuid = lambda uid: _FakePw6("")
    check("terminal: ...and an empty passwd shell falls back too",
          _tsm6._login_shell() == "/bin/bash", "got %r" % (_tsm6._login_shell(),))
finally:
    _pwd6.getpwuid = _real_getpw6
check("terminal: the shell is not read from the environment",
      "environ.get(\"SHELL\")" not in _modsrc("panel/ops/terminal_session.py"),
      "$SHELL is back — systemd does not set it, so this silently ignores the account's shell")
# ── a firewall the panel could not READ is not a firewall with nothing in it ──────────────────
# ufw_blocked_ips discarded the return code, so an unreadable firewall answered {} — the same
# thing "no IPs are blocked" answers. _autoblock_reconcile reads "not in blocked" as "needs
# blocking", so every offender looked unblocked and it re-issued a delete+add for each of them,
# every cycle, against a host that was not answering. It already guards its OTHER read the same
# way (`if top is None`); this one was simply missed.
_so6 = _il6.import_module("panel.ops.system_ops")
_real_runverb6 = _so6._run_verb
_UFW_SAMPLE6 = ("Status: active\n"
                "To                         Action      From\n"
                "Anywhere                   DENY IN     203.0.113.9                # panel-autoblock\n")
try:
    _so6._run_verb = lambda *a, **k: ("", "ufw: command not found", 127)
    _failed6 = _so6.ufw_blocked_ips()
    check("firewall: an unreadable firewall answers None, not an empty dict",
          _failed6 is None,
          "answered %r — indistinguishable from 'nothing is blocked'" % (_failed6,))
    _so6._run_verb = lambda *a, **k: (_UFW_SAMPLE6, "", 0)
    _read6 = _so6.ufw_blocked_ips()
    check("firewall: ...and a successful read still parses its rules",
          _read6 == {"203.0.113.9": "panel-autoblock"},
          "parsed %r" % (_read6,))
    _so6._run_verb = lambda *a, **k: ("Status: active\n", "", 0)
    _empty6 = _so6.ufw_blocked_ips()
    check("firewall: ...and a firewall with genuinely nothing blocked still answers {}",
          _empty6 == {}, "answered %r — that would skip the reconcile instead" % (_empty6,))
    # A DISABLED firewall reaches here through the SUCCESSFUL path, which the rc guard cannot see:
    # `ufw status` on an installed-but-inactive host exits 0 and prints exactly one line,
    # "Status: inactive", with no rule rows. The parse found no DENY lines and answered {} — "the
    # panel has blocked nobody" — for a firewall whose stored rules it cannot read. _autoblock
    # reads "not in blocked" as "needs blocking" and `ufw deny from <ip>` STORES a rule and exits 0
    # while inactive, so every offender was re-blocked and audited as applied, hourly, forever,
    # with no packet being dropped.
    _so6._run_verb = lambda *a, **k: ("Status: inactive\n", "", 0)
    _inactive6 = _so6.ufw_blocked_ips()
    check("firewall: an INACTIVE firewall is unreadable (None), not a firewall with nothing in it",
          _inactive6 is None,
          "answered %r — autoblock would re-issue every block against a firewall that is off"
          % (_inactive6,))
    # ...in any language. ufw translates the Status line whole (Dutch: `Status: inactief`), so the
    # English substring test missed it and the inactive firewall read as "nothing blocked" again.
    _so6._run_verb = lambda *a, **k: ("Status: inactief\n", "", 0)
    _inactive6 = _so6.ufw_blocked_ips()
    check("firewall: a TRANSLATED inactive firewall is unreadable (None) too",
          _inactive6 is None, "answered %r" % (_inactive6,))
    _so6._run_verb = lambda *a, **k: (_UFW_SAMPLE6.replace("Status: active", "Status: actief")
                                      .replace("From\n", "From\n--                         ------      ----\n"), "", 0)
    _read6 = _so6.ufw_blocked_ips()
    check("firewall: ...while a translated ACTIVE one still parses its rules (positive control)",
          _read6 == {"203.0.113.9": "panel-autoblock"}, "parsed %r" % (_read6,))
finally:
    _so6._run_verb = _real_runverb6

# ...and the caller must act on the difference, not just receive it.
_mon6 = _il6.import_module("panel.services.monitoring")
# Review 1108: the panel host's reconcile also spares its own addresses and its signed-in superadmins,
# both read live (part159 holds that). These checks are about the reads and counts around it: nothing
# to spare here, restored after the last of them.
_spare_saved6 = _mon6._r38a_spare_admins
_mon6._r38a_spare_admins = lambda remote, new: new


class _FakeRemote6:
    name = "unit-host"
    is_local = True
    id = 4242


_denied6 = []
_undenied6 = []
_saved6 = (_mon6.so.fail2ban_attempt_counts, _mon6.so.ufw_blocked_ips,
           _mon6.so.ufw_deny_ip, _mon6.so.ufw_undeny_ip)
try:
    _mon6.so.fail2ban_attempt_counts = lambda *a, **k: {"203.0.113.9": 99999}
    _mon6.so.ufw_deny_ip = lambda ip, tag=None: (_denied6.append(ip), (True, "ok"))[1]
    _mon6.so.ufw_undeny_ip = lambda ip: (_undenied6.append(ip), (True, "ok"))[1]
    _mon6.so.ufw_blocked_ips = lambda: None            # the firewall could not be read
    # Caught, not allowed to propagate: part06 is imported for its side effects, so an exception
    # here takes the other 2000 checks down with it and the run reports a crash instead of a
    # failure. Without the guard this raises AttributeError on None.items() — which IS the
    # failure, so record it as one.
    try:
        _res6 = _mon6._autoblock_reconcile(_FakeRemote6())
    except Exception as _e6:
        _res6 = "raised %r" % (_e6,)
    check("firewall: autoblock does nothing at all when the firewall read failed",
          _res6 == (0, 0) and not _denied6 and not _undenied6,
          "returned %r after denying %r / undenying %r" % (_res6, _denied6, _undenied6))
    _mon6.so.ufw_blocked_ips = lambda: {}              # read fine, nothing blocked yet
    _res6 = _mon6._autoblock_reconcile(_FakeRemote6())
    check("firewall: ...and still blocks an offender when the read SUCCEEDED (positive control)",
          _denied6 == ["203.0.113.9"],
          "denied %r — the guard is refusing every cycle, not just the unreadable ones"
          % (_denied6,))
    check("firewall: ...and a block that WORKED is counted",
          _res6 == (1, 0), "returned %r for one successful block" % (_res6,))
    # ...and one that did NOT work is not. The caller turns these two numbers straight into an
    # audit row ("+%d blocked, -%d released"), so counting attempts means the log records rules
    # that never landed — ufw down, or the host stopped answering mid-cycle.
    _denied6.clear()
    _mon6.so.ufw_deny_ip = lambda ip, tag=None: (_denied6.append(ip), (False, "ufw: command not found"))[1]
    _res6 = _mon6._autoblock_reconcile(_FakeRemote6())
    check("firewall: a block the host REFUSED is not counted as applied",
          _res6 == (0, 0) and _denied6 == ["203.0.113.9"],
          "returned %r after a deny that failed — the audit row would claim a rule that never "
          "landed (attempted: %r)" % (_res6, _denied6))
finally:
    (_mon6.so.fail2ban_attempt_counts, _mon6.so.ufw_blocked_ips,
     _mon6.so.ufw_deny_ip, _mon6.so.ufw_undeny_ip) = _saved6

# ── auto-block must never touch a block the panel did not write ───────────────────────────────
# The blocked-IP readers kept only `panel-` tagged DENY rows, so an operator's own
# `ufw deny from <ip>` read as "not blocked". The reconcile then called ufw_deny_ip, which ran
# `ufw delete deny from <ip>` FIRST — ufw removes a matching rule whatever its comment — and
# inserted a panel-autoblock rule in its place, which it RELEASED once the firewalled (so silent)
# address aged below the threshold. Driven through the real readers and writers: only the verb
# runner is stubbed, and it records every privileged command.
# The operator's denies sit ABOVE the allow: ufw stops at the first match, so only there do they
# block anything (the rules below the allow are the shadowed case, further down). The IPv6 deny
# sits below an IPv4 allow, which never sees its packets.
_ab_listing6 = ("Status: active\n\n"
                "To                         Action      From\n"
                "--                         ------      ----\n"
                "Anywhere                   DENY        203.0.113.9                # panel-autoblock\n"
                "Anywhere                   DENY        203.0.113.7\n"
                "Anywhere                   DENY        203.0.113.8                # ssh brute\n"
                "Anywhere                   REJECT      198.51.100.0/24\n"
                "22/tcp                     DENY        198.51.100.3\n"
                "27015                      DENY        Anywhere\n"
                "22/tcp                     ALLOW       Anywhere\n"
                "Anywhere (v6)              DENY        2001:db8::66\n")
check("autoblock: the deny reader sees EVERY all-ports block, tagging the ones the panel did not write",
      SO._ufw_deny_sources(_ab_listing6) == {"203.0.113.9": "panel-autoblock", "203.0.113.7": "",
                                              "203.0.113.8": "", "198.51.100.0/24": "",
                                              "2001:db8::66": ""},
      "read %r" % (SO._ufw_deny_sources(_ab_listing6),))
check("autoblock: ...and an operator's rule for an address outranks the panel's own tag for it",
      SO._ufw_deny_sources(_ab_listing6 + "Anywhere                   DENY        203.0.113.9\n")
      .get("203.0.113.9") == "",
      "the panel's tag won, so the reconcile could 'release' (delete) the operator's rule")
# ...but an operator's deny BELOW an allow blocks nothing: ufw appends a hand-typed
# `ufw deny from <ip>` after `22/tcp LIMIT` and `27015 ALLOW`, and every packet to those ports
# meets the allow first. Read as "blocked", the reconcile skipped the address, the offenders
# table badged it and the Block button left it alone — while it kept reaching SSH.
_sh_listing6 = ("Status: active\n\n"
                "To                         Action      From\n"
                "--                         ------      ----\n"
                "22/tcp                     LIMIT       Anywhere\n"
                "27015                      ALLOW       Anywhere\n"
                "Anywhere                   DENY        203.0.113.20               # ssh brute!\n"
                "Anywhere                   DENY        203.0.113.21\n"
                "Anywhere                   REJECT      203.0.113.22\n"
                "22/tcp (v6)                LIMIT       Anywhere (v6)\n"
                "Anywhere (v6)              DENY        2001:db8::20\n")
_sh_late6 = {}
_sh_read6 = SO._ufw_deny_sources(_sh_listing6, _sh_late6)
check("autoblock: an operator's deny BELOW an allow of its family is not read as a block",
      not {"203.0.113.20", "203.0.113.21", "203.0.113.22", "2001:db8::20"} & set(_sh_read6),
      "read %r" % (_sh_read6,))
check("autoblock: ...it is handed back as shadowed, with its comment and action",
      _sh_late6.get("203.0.113.20") == {"comment": "ssh brute!", "action": "DENY", "log": ""}
      and _sh_late6.get("203.0.113.22", {}).get("action") == "REJECT"
      and "2001:db8::20" in _sh_late6, "shadowed %r" % (_sh_late6,))
_sh_above6 = ("Anywhere                   DENY        203.0.113.20\n"
              "22/tcp                     ALLOW       10.0.0.0/8\n"
              "Anywhere                   DENY        203.0.113.21\n"
              "22/tcp                     LIMIT       Anywhere\n")
check("autoblock: ...while one ABOVE the allows, or below an allow for other sources only, still "
      "is (positive control)",
      SO._ufw_deny_sources(_sh_above6) == {"203.0.113.20": "", "203.0.113.21": ""},
      "read %r" % (SO._ufw_deny_sources(_sh_above6),))
# `ufw allow in on tailscale0` — the panel adds it itself, usually before any deny — only ever
# sees tailnet sources. Read as an allow from Anywhere, every operator deny below it looked
# shadowed: badged unblocked while it blocked, and moved on the next Block.
_sh_ts6 = ("Anywhere on tailscale0     ALLOW IN    Anywhere\n"
           "Anywhere                   DENY        203.0.113.30\n"
           "Anywhere                   DENY        100.101.2.3\n"
           "Anywhere (v6) on tailscale0 ALLOW IN   Anywhere (v6)\n"
           "Anywhere (v6)              DENY        2001:db8::30\n")
_sh_ts_late6 = {}
_sh_ts_read6 = SO._ufw_deny_sources(_sh_ts6, _sh_ts_late6)
check("autoblock: an operator's deny below the tailscale0 allow still blocks a public address",
      _sh_ts_read6 == {"203.0.113.30": "", "2001:db8::30": ""},
      "read %r, shadowed %r" % (_sh_ts_read6, _sh_ts_late6))
check("autoblock: ...while a tailnet address below it is shadowed (positive control)",
      set(_sh_ts_late6) == {"100.101.2.3"}, "shadowed %r" % (_sh_ts_late6,))
_ab_verbs6 = []
_ab_saved6 = (SO._run_verb, _mon6.so.fail2ban_attempt_counts, _mon6.tailnet_exempt_ips,
              _mon6._autoblock_threshold, _mon6._whitelist_networks)
_ab_track6 = False


def _ab_run6(verb, args=(), **k):
    global _ab_listing6
    if verb == "ufw-status":
        return (_ab_listing6, "", 0)
    _ab_verbs6.append((verb, list(args)))
    if verb == "ufw-delete-deny-ip" and _ab_track6:
        # As ufw does: the deny for that address is gone from the next read. ufw_undeny_ip reads
        # the firewall again after its delete (review 1015d), and a listing that never changed
        # read as a release that removed nothing. Only while _ab_track6: the checks after the
        # release check start from the listing as it was.
        _ab_listing6 = re.sub(r"(?m)^[^\n]*DENY +%s(?: [^\n]*)?\n" % re.escape(args[0]), "",
                              _ab_listing6, count=1)
    return ("", "", 0)


try:
    SO._run_verb = _ab_run6
    _mon6.tailnet_exempt_ips = lambda remote, ips: set()
    _mon6._autoblock_threshold = lambda: 20
    _mon6._whitelist_networks = lambda: []
    # .7 and .8 are the operator's, over threshold; .10 has no rule, over threshold; .9 is ours and
    # has aged to nothing; 2001:db8::66 is the operator's and has too.
    _mon6.so.fail2ban_attempt_counts = lambda *a, **k: {"203.0.113.7": 50, "203.0.113.8": 40,
                                                        "203.0.113.10": 30}
    # ...and .11 carries BOTH a panel auto-block and the operator's own rule, and has aged out.
    _ab_listing6 += ("Anywhere                   DENY        203.0.113.11               # panel-autoblock\n"
                     "Anywhere                   DENY        203.0.113.11\n")
    _ab_kept6, _ab_track6 = _ab_listing6, True
    _res6 = _mon6._autoblock_reconcile(_FakeRemote6())
    # The checks below start from the same listing (.9 still auto-blocked).
    _ab_listing6, _ab_track6 = _ab_kept6, False
    check("autoblock: an operator's own block is neither deleted nor replaced",
          not any(a[0] in ("203.0.113.7", "203.0.113.8") for v, a in _ab_verbs6),
          "commands run for the operator's addresses: %r" % (_ab_verbs6,))
    check("autoblock: ...nor 'released' when its address falls below the threshold",
          ("ufw-delete-deny-ip", ["2001:db8::66"]) not in _ab_verbs6, repr(_ab_verbs6))
    check("autoblock: ...even when a panel auto-block sits beside it for the same address "
          "(a release deletes both)",
          ("ufw-delete-deny-ip", ["203.0.113.11"]) not in _ab_verbs6, repr(_ab_verbs6))
    check("autoblock: ...while an unblocked offender is blocked with an INSERT alone (positive control)",
          ("ufw-deny-ip", ["203.0.113.10", "panel-autoblock"]) in _ab_verbs6
          and ("ufw-delete-deny-ip", ["203.0.113.10"]) not in _ab_verbs6, repr(_ab_verbs6))
    check("autoblock: ...and the panel's own stale auto-block is still released (positive control)",
          ("ufw-delete-deny-ip", ["203.0.113.9"]) in _ab_verbs6 and _res6 == (1, 1),
          "returned %r, ran %r" % (_res6, _ab_verbs6))
    # The Block button runs the same writer. On an operator's rule it must leave it alone; on the
    # panel's own auto-block it re-tags it as manual (which the reconcile then never releases).
    _ab_verbs6.clear()
    _okb6, _msgb6 = SO.ufw_deny_ip("203.0.113.7")
    check("block: an address the operator already blocked is left as it is",
          _okb6 is True and not _ab_verbs6, "ran %r (%r)" % (_ab_verbs6, _msgb6))
    _ab_verbs6.clear()
    SO.ufw_deny_ip("203.0.113.9", tag="panel-block")
    check("block: ...and an auto-block is re-tagged as manual (positive control)",
          _ab_verbs6 == [("ufw-delete-deny-ip", ["203.0.113.9"]),
                         ("ufw-deny-ip", ["203.0.113.9", "panel-block"])], repr(_ab_verbs6))
    # The remote twin shares the decision; its reader must hand it the same answer.
    _ab_rp6 = _sm_core.run_privileged
    try:
        _ab_rverbs6 = []
        _sm_core.run_privileged = lambda s, v, a=(), **k: (
            (_ab_listing6, "", 0) if v == "ufw-status" else (_ab_rverbs6.append((v, list(a))), ("", "", 0))[1])
        _okr6, _ = _sm_hosts.remote_ufw_deny_ip(NS(name="h"), "203.0.113.8", tag="panel-autoblock")
        check("block (remote): an operator's commented block is left as it is",
              _okr6 is True and not _ab_rverbs6, "ran %r" % (_ab_rverbs6,))
        _sm_core.run_privileged = lambda s, v, a=(), **k: ("Status: inactive\n", "", 0)
        check("block (remote): an INACTIVE remote firewall is unreadable (None), as on the panel host",
              _sm_hosts.remote_ufw_blocked_ips(NS(name="h")) is None,
              "answered %r" % (_sm_hosts.remote_ufw_blocked_ips(NS(name="h")),))
    finally:
        _sm_core.run_privileged = _ab_rp6

    # ── a shadowed operator deny is MOVED to the top, still theirs ──
    # A plain insert does nothing here: ufw keeps one rule per match and answers a second
    # `deny from <ip>` with "Skipping inserting existing rule", exit 0 — a "Blocked" that changed
    # nothing. So the move is a delete and an insert carrying the operator's comment, never a
    # panel- tag (which the reconcile would one day release).
    _sh_verbs6, _sh_fail6 = [], set()

    def _sh_run6(verb, args=(), **k):
        if verb == "ufw-status":
            return (_sh_listing6, "", 0)
        _sh_verbs6.append((verb, list(args)))
        return ("", "ERROR: boom", 1) if verb in _sh_fail6 else ("", "", 0)
    SO._run_verb = _sh_run6
    _okm6, _msgm6 = SO.ufw_deny_ip("203.0.113.20")
    check("block: an operator's deny below the allows is moved to the top under THEIR comment",
          _okm6 is True and _sh_verbs6 == [("ufw-delete-deny-ip", ["203.0.113.20"]),
                                          ("ufw-deny-ip", ["203.0.113.20", "ssh brute"])],
          "ran %r (%r)" % (_sh_verbs6, _msgm6))
    check("block: ...and the blocked-IP read the offenders table uses no longer badges it",
          "203.0.113.20" not in (SO.ufw_blocked_ips() or {}), repr(SO.ufw_blocked_ips()))
    _sh_verbs6.clear()
    _mon6.so.fail2ban_attempt_counts = lambda *a, **k: {"203.0.113.21": 50}
    _resm6 = _mon6._autoblock_reconcile(_FakeRemote6())
    check("autoblock: an offender whose own deny is shadowed is moved, not skipped or re-tagged",
          _resm6 == (1, 0) and _sh_verbs6 == [("ufw-delete-deny-ip", ["203.0.113.21"]),
                                             ("ufw-deny-ip", ["203.0.113.21", ""])],
          "returned %r, ran %r" % (_resm6, _sh_verbs6))
    _sh_verbs6.clear()
    _okj6, _ = SO.ufw_deny_ip("203.0.113.22")
    check("block: ...but a REJECT one, which `ufw delete deny` does not match, is refused untouched",
          _okj6 is False and not _sh_verbs6, "ran %r" % (_sh_verbs6,))
    # IPv6 was refused too, because the verb's `insert 1` is refused for IPv6 while IPv4 rules
    # exist — and the refusal told the operator to run `ufw prepend` by hand, which is what the
    # verb itself has done since. It is moved like an IPv4 one.
    _okv6, _msgv6 = SO.ufw_deny_ip("2001:db8::20")
    check("block: ...while a shadowed IPv6 DENY is moved to the top like an IPv4 one",
          _okv6 is True and _sh_verbs6 == [("ufw-delete-deny-ip", ["2001:db8::20"]),
                                          ("ufw-deny-ip", ["2001:db8::20", ""])],
          "ran %r (%r)" % (_sh_verbs6, _msgv6))
    check("block: ...and the verb that puts it back is `ufw prepend`, which IPv6 accepts",
          SO._priv.tool_argv("ufw-deny-ip", ["2001:db8::20", ""])[1:3] == ["prepend", "deny"],
          repr(SO._priv.tool_argv("ufw-deny-ip", ["2001:db8::20", ""])))
    _sh_verbs6.clear()
    _sh_fail6.add("ufw-deny-ip")
    _okf6, _msgf6 = SO.ufw_deny_ip("203.0.113.20")
    check("block: ...and a move whose insert fails tries to put the rule back, and says it failed",
          _okf6 is False and [v for v, a in _sh_verbs6].count("ufw-deny-ip") == 2
          and "could not be put back" in _msgf6, "ran %r (%r)" % (_sh_verbs6, _msgf6))
    _sh_fail6.clear()
    _ab_rp6 = _sm_core.run_privileged
    try:
        _sh_verbs6.clear()
        _sm_core.run_privileged = lambda s, v, a=(), **k: _sh_run6(v, a)
        _okrm6, _ = _sm_hosts.remote_ufw_deny_ip(NS(name="h"), "203.0.113.20", tag="panel-autoblock")
        check("block (remote): the remote twin moves a shadowed operator deny the same way",
              _okrm6 is True and _sh_verbs6 == [("ufw-delete-deny-ip", ["203.0.113.20"]),
                                                ("ufw-deny-ip", ["203.0.113.20", "ssh brute"])],
              "ran %r" % (_sh_verbs6,))
    finally:
        _sm_core.run_privileged = _ab_rp6
    SO._run_verb = _ab_run6

    # ── ...and it sees every offender, not the display's top 100 ──
    # The reconcile read fail2ban_top_ips(100): over-threshold addresses ranked below 100 were never
    # blocked, and a blocked one — which logs nothing more — was released while still over the
    # threshold once 100 newer ones out-counted it. Driven through the real count reader.
    _mon6.so.fail2ban_attempt_counts = _ab_saved6[1]
    _wave6 = ["198.18.%d.%d" % (i // 250, i % 250 + 1) for i in range(150)]
    _loglines6 = "".join("2026-09-20 10:00:00,000 fail2ban.filter [1]: INFO [sshd] Found %s\n" % ip
                         for i, ip in enumerate(_wave6) for _ in range(25 + i))
    _loglines6 += "".join("2026-09-20 10:00:00,000 fail2ban.filter [1]: INFO [sshd] Found 203.0.113.9\n"
                          for _ in range(21))     # ours: still over threshold, ranked 151st
    _ab_verbs6.clear()

    def _ab_run6b(verb, args=(), **k):
        if verb == "f2b-log-lines":
            return (_loglines6, "", 0)
        return _ab_run6(verb, args, **k)
    SO._run_verb = _ab_run6b
    _mon6._autoblock_reconcile(_FakeRemote6())
    _blocked6 = {a[0] for v, a in _ab_verbs6 if v == "ufw-deny-ip"}
    check("autoblock: every address over the threshold is blocked, not just the top 100",
          _blocked6 == set(_wave6), "blocked %d of %d" % (len(_blocked6 & set(_wave6)), len(_wave6)))
    check("autoblock: ...and an auto-block still over the threshold is not released for ranking low",
          ("ufw-delete-deny-ip", ["203.0.113.9"]) not in _ab_verbs6, "released while at 21 >= 20")
finally:
    (SO._run_verb, _mon6.so.fail2ban_attempt_counts, _mon6.tailnet_exempt_ips,
     _mon6._autoblock_threshold, _mon6._whitelist_networks) = _ab_saved6
    _mon6._r38a_spare_admins = _spare_saved6

# ── "could not check" must not render as "all files match" ────────────────────────────────────
# _compute_panel_integrity fails SAFE: when git cannot be run it answers clean:true WITH
# verified:false, and its comment says "never claim the files are verified-clean when we couldn't
# actually run the check". loadIntegrity() then read `clean` alone and showed the green tick, so
# the front end undid the back end's refusal. Driven in a rendered panel before this was fixed:
# the tick appeared and the server's own message was shown nowhere.
_integ_js6 = open(os.path.join(_root, "panel", "static", "js", "remote_manage_host.js"),
                  encoding="utf-8").read()
_fn6 = _integ_js6.partition("function loadIntegrity()")[2].split("\nfunction ", 1)[0]
check("integrity: the pane reads `verified`, not just `clean`",
      "d.verified" in _fn6,
      "loadIntegrity ignores the flag the server sets when it could not run the check")
check("integrity: ...and it tests it BEFORE deciding the files are clean",
      "d.verified" in _fn6 and "d.clean" in _fn6
      and _fn6.index("d.verified") < _fn6.index("d.clean"),
      "the clean branch runs first, so an unverified answer still renders the green tick")
_rm_html6 = open(os.path.join(_root, "panel", "templates", "remote_manage.html"), encoding="utf-8").read()
check("integrity: ...and there is somewhere to SAY so",
      'id="diag-integrity-unknown"' in _rm_html6 and "diag-integrity-unknown" in _fn6,
      "nothing renders the reason, so an unverifiable host shows an empty panel instead")

# ── the terminal must not say "Connected" before anything has connected ───────────────────────
# term_ready means the session was OPENED. For a pty and for a paramiko channel that is the same
# thing as connected, but the tailscale transport is a plain `ssh -tt` and Popen returns the
# moment the PROCESS starts — so an unreachable host read "Connected to <host>." for the whole
# seventeen seconds ssh spent dialling, and only then admitted the session had closed. Measured
# against a host that does not answer: status at t+3s was "Connected", the real answer
# ("connect to host ... Connection timed out") arrived at t+16.9s.
#
# The first byte back is the honest signal whatever the transport, so the claim moved to the
# output handler. A reachable host's prompt lands in milliseconds and it reads the same as before
# — verified at 150ms for both a local pty and a real remote.
_ht_src6 = open(os.path.join(_root, "panel", "static", "js", "host_terminal.js"), encoding="utf-8").read()


def _handler_body6(event):
    """The body of one sock.on('<event>', ...) handler, up to the next handler."""
    marker = "sock.on('%s'" % event
    if marker not in _ht_src6:
        return None
    rest = _ht_src6.split(marker, 1)[1]
    nxt = rest.find("sock.on('")
    return rest[:nxt] if nxt != -1 else rest


_ready6 = _handler_body6("term_ready")
_outh6 = _handler_body6("term_output")
check("terminal: the term_ready and term_output handlers are both there to check",
      _ready6 is not None and _outh6 is not None,
      "a handler was renamed — re-point this gate (ready=%r output=%r)"
      % (_ready6 is not None, _outh6 is not None))
check("terminal: term_ready does not claim a connection",
      _ready6 is not None and "Connected to" not in _ready6,
      "the session being OPENED is not the host being reachable — the tailscale transport's "
      "Popen returns before ssh has dialled, so this reads 'Connected' at a host that is down")
check("terminal: ...and the first byte back is what claims it",
      _outh6 is not None and "Connected to" in _outh6,
      "nothing ever upgrades the status, so a working terminal never says it connected")
check("terminal: ...claimed once, not on every chunk",
      _outh6 is not None and "sawOutput" in _outh6,
      "without a latch this re-sets the status on every chunk of output, overwriting anything "
      "the exit handler has since put there")

# ── ...and the socket it all arrives on has to carry the mount ────────────────────────────────
# `io()` with no options uses socket.io-client's built-in default path, "/socket.io" at the SITE
# ROOT (confirmed in the vendored client, v4.7.5: (n=n||{}).path||"/socket.io"). Under a mount —
# Tailscale Serve with tailscale_mount "/lgsm" — that handshake is outside the mount and 404s, so
# `connect` never fires, term_open is never emitted, and the page sits on "Connecting…" over a
# blank black box for ever: term_error and disconnect BOTH need a connection that was never made,
# so nothing was ever shown. The console on the same panel keeps working, because panel.js and
# server_detail.js prefix their path — this was the one socket in the panel that did not.
_ht_io6 = re.search(r"sock\s*=\s*io\(([^;]*)\)", _ht_src6)
check("terminal: the socket handshake path carries the mount prefix",
      _ht_io6 is not None and "MOUNT" in _ht_io6.group(1) and "/socket.io" in _ht_io6.group(1),
      "io(%s) — on a sub-path panel that asks the site root, and the page never connects"
      % (_ht_io6.group(1) if _ht_io6 else "<no `sock = io(...)` call found>"))
_pjs6 = open(os.path.join(_root, "panel", "static", "js", "panel.js"), encoding="utf-8").read()
check("terminal: ...the same way its sibling client does (positive control)",
      "MOUNT + '/socket.io'" in _pjs6,
      "panel.js does not prefix it either, so the gate above is asserting a shape nothing has — "
      "re-point it at whatever the siblings do now")
_cerr6 = _handler_body6("connect_error")
check("terminal: a handshake that never completes says so, instead of 'Connecting…' for ever",
      _cerr6 is not None and "_status(" in _cerr6,
      "nothing writes to #term-status when the socket never connects, so the only symptom of a "
      "wrong path is a page that claims it is connecting and never stops")

# ── a message must not send the reader to a file that is not there ────────────────────────────
# PERMISSION_DESCRIPTIONS[USE_TERMINAL] read "powerful — see SECURITY.md", and no SECURITY.md was
# where the reader would look — so the one permission whose consequences most need explaining
# pointed an admin at nothing. Written by me, in the commit that added the permission. (It lives
# in .github/ now, one of the places GitHub reads a security policy from, so that counts too.)
#
# Scanned across the strings the panel SHOWS, not just that table: a docs pointer is only worth
# printing if it resolves.
# The strings the panel shows live in its Python, templates, scripts and es/fr catalogs, and every docs
# file it points at is lower-case now (docs/install.md, docs/sftp.md): read them all, either case.
_DOC_REF6 = re.compile(r"(?<![%\w.-])((?:[\w.-]+/)*[A-Za-z0-9_-]+\.md)\b")


def _doc_ref_resolves6(ref, src):
    """Whether a .md name in `src` is a file.

    A path is read from the checkout (a GitHub blob/<branch>/ URL's tail too) or beside the file; a bare
    name in the root, .github/, docs/ or beside the file.
    """
    if "/" in ref:
        tail = re.sub(r"^.*?\bblob/[^/]+/", "", ref)
        return any(os.path.isfile(os.path.join(_d6, tail)) for _d6 in (_root, os.path.dirname(src),
                                                                         os.path.dirname(os.path.dirname(src))))
    return any(os.path.isfile(os.path.join(_d6, ref)) for _d6 in (_root, os.path.join(_root, ".github"),
                                                                    os.path.join(_root, "docs"), os.path.dirname(src)))


_doc_refs6, _doc_seen6 = [], set()
for _pyf6 in sorted(_f6 for _x6 in ("py", "html", "js", "json")
                    for _f6 in glob.glob(os.path.join(_root, "panel", "**", "*." + _x6), recursive=True)):
    _rel6 = os.path.relpath(_pyf6, _root)
    for _lineno6, _line6 in enumerate(open(_pyf6, encoding="utf-8"), 1):
        if _pyf6.endswith(".py") and _line6.lstrip().startswith("#"):
            continue                      # a comment is for a reader of the source, not a user
        for _m6 in _DOC_REF6.finditer(_line6):
            _doc_seen6.add((_rel6, _m6.group(1)))
            if not _doc_ref_resolves6(_m6.group(1), _pyf6):
                _doc_refs6.append("%s:%d -> %s" % (_rel6, _lineno6, _m6.group(1)))
# One reference the panel shows, per kind of file read, so dropping an extension or breaking its glob fails
# here (a template-only floor passed with Python, scripts and catalogs unread; and docs/sftp.md's one
# template mention is inside a Jinja comment no user sees).
_DOC_PINS6 = {("panel/ops/system_ops.py", "docs/CHANGELOG.md"), ("panel/templates/_whats_new.html", "blob/main/docs/CHANGELOG.md"),
              ("panel/static/js/manage_remotes.js", "docs/install.md"),
              ("panel/translations/es/actions.json", "docs/install.md"),
              ("panel/translations/fr/actions.json", "docs/install.md")}
check("docs: no user-facing string points at a file that does not exist (Python, templates, scripts and "
      "the es/fr catalogs; one reference each kind shows is among those read)",
      not _doc_refs6 and _DOC_PINS6 <= _doc_seen6,
      "dangling: %s — the reader is told to go and read something that is not in the repo"
      % ("; ".join(_doc_refs6[:8]) or "unread: %s" % sorted(_DOC_PINS6 - _doc_seen6),))
# ...and the check is not vacuous: it must be able to SEE a .md reference at all, and judge it.
eq("docs: ...and the scan finds a .md reference in either case, with its path, and not a %s.md format (control)",
   [_m6.group(1) for _m6 in _DOC_REF6.finditer('see README.md, "docs/sftp.md" and %s.md')]
   + [_doc_ref_resolves6("docs/nosuch.md", __file__), _doc_ref_resolves6("docs/sftp.md", __file__)],
   ["README.md", "docs/sftp.md", False, True])

# ── the route-coverage tool must not flatter its own answer ───────────────────────────────────
# tools/route_coverage.py reports which route bodies no suite enters. Its first version shared one
# work tree across all nine suites, and three of them refuse to run when data/panel.db exists —
# they print SKIP and **exit 0**. So the first suite's database silently disabled four of the
# others and the tool reported a SMALLER untested set than the truth: a measurement wrong in the
# direction that looks like progress.
#
# Two properties make the answer honest, and both are one line each to delete by accident.
_rc_src6 = open(os.path.join(_root, "tools", "route_coverage.py"), encoding="utf-8").read()
_rc_code6 = "\n".join(_ln for _ln in _rc_src6.splitlines()
                      if not _ln.lstrip().startswith("#"))          # not its own explanation
# Scoped to the LOOP, not to the file: _report() clears data/ too, so searching the whole source
# matched that copy and the gate passed with the clearing deleted from the loop — which is the
# only place it prevents anything. Caught by mutation, which is the entire point of doing it.
_rc_loop6 = _rc_code6.partition("def _run_suites")[2].split("\ndef ", 1)[0]

# ── run-tests.sh's skip detector reads a SKIP line, not the word "skip" in a check name ─────
# It was case-insensitive and matched "skip" anywhere before a space, so a PASSING check named
# "...hands a safety-copy refusal to the skip dialog..." failed CI as a skipped suite. Run the
# real run_suite function under bash against a stub suite that prints each shape.
import subprocess as _rs6_sp
import tempfile as _rs6_tmp
with open(os.path.join(_root, "tools", "run-tests.sh"), encoding="utf-8") as _rs6_fh:
    _rs6_src = _rs6_fh.read()
_rs6_i = _rs6_src.index("run_suite() {")
_rs6_fn = _rs6_src[_rs6_i:_rs6_src.index("\n}\n", _rs6_i) + 3]
_rs6_dir = _rs6_tmp.mkdtemp()


def _rs6_verdict(text):
    """rc of run_suite for a suite that prints `text` and exits 0."""
    stub = os.path.join(_rs6_dir, "suite.py")
    with open(stub, "w", encoding="utf-8") as fh:
        fh.write("print(%r)\n" % text)
    r = _rs6_sp.run(["bash", "-c", 'set -e; PY=%s; %s run_suite label %s'
                     % (sys.executable, _rs6_fn, stub)],
                    cwd=_rs6_dir, capture_output=True, text=True, timeout=30)
    return r.returncode


# Each SKIP shape carries a full tally (review 1015c): without one the tally rule below fails it
# too, and these checks stayed green with the SKIP detector deleted. unit_test.py really prints a
# tally of what ran and then its "DID NOT RUN" summary.
for _rs6_text, _rs6_want, _rs6_what in (
        ("SKIP: panel.db already exists\n\n1 / 1 checks passed", 1, "a DB suite's 'SKIP:' line"),
        ("PASS  a\n\n1 CHECK(S) DID NOT RUN:\n  SKIP  x   [no esprima]\n\n1 / 1 checks passed", 1,
         "an indented summary SKIP"),
        ("SKIP  some check   [reason]\n\n1 / 1 checks passed", 1, "a check-level SKIP row"),
        ("PASS  a\n\n5 / 5 checks passed\n\n1 CHECK(S) DID NOT RUN:\n  SKIP  x   [r]", 1,
         "a full tally followed by a DID NOT RUN summary"),
        ("PASS  backups: hands a refusal to the skip dialog\n\n1 / 1 checks passed", 0,
         "a passing check whose NAME says 'skip'")):
    check("run-tests: run_suite reads %s as %s" % (_rs6_what, "a skip" if _rs6_want else "a pass"),
          _rs6_verdict(_rs6_text) == _rs6_want, "rc=%r for %r" % (_rs6_verdict(_rs6_text), _rs6_text[:60]))
# ...and a suite that exits 0 must have counted to the end (tests1015b): no tally, or a tally of
# two different numbers, is a suite that stopped early or failed without saying so.
for _rs6_text, _rs6_what in (("PASS  a", "no tally at all"),
                             ("PASS  a\n\n3 / 4 checks passed", "a tally that is not N / N"),
                             ("\n0 / 0 checks passed", "a tally of nothing")):
    check("run-tests: run_suite fails a suite that exits 0 with %s" % _rs6_what,
          _rs6_verdict(_rs6_text) == 1, "rc=%r for %r" % (_rs6_verdict(_rs6_text), _rs6_text))


# ── RUN_TESTS_PARALLEL's lanes can never turn a red or unfinished suite green (tests1015b) ──
# run_lanes runs three lanes of suites side by side and judges each by its exit status. The real
# function, under bash, over stand-in suites: a lane whose FIRST suite fails while its second
# passes (set -e must stop it, not let the last word win), a lane killed before it finished, and
# the control, every lane passing.
def _rl6_rc(lanes):
    """Exit status of run_lanes when its suite functions (and lane_tree) are the bodies in `lanes`."""
    _i = _rs6_src.index("lane_tree() {")
    _fns = _rs6_src[_i:_rs6_src.index("\n}\n", _rs6_src.index("run_lanes() {")) + 3]
    _stubs = "".join("%s() {\n%s\n}\n" % (_n, _b) for _n, _b in lanes.items())
    _sh = ("set -euo pipefail; RT_TMP=$(mktemp -d %s/rl-XXXXXX); %s%s run_lanes"
           % (_rs6_dir, _fns, _stubs))
    return _rs6_sp.run(["bash", "-c", _sh], cwd=_rs6_dir, capture_output=True, text=True,
                       timeout=60).returncode


# lane_tree copies a git checkout; the stand-in lanes need only a directory of their own.
_rl6_ok = {"lane_tree": 'mktemp -d "$RT_TMP/lane-XXXXXX"',
           "unit_suite": "echo '1 / 1 checks passed'", "other_suites": "echo '1 / 1 checks passed'",
           "rbac_suite": "echo '1 / 1 checks passed'", "smoke_suite": "echo '1 / 1 checks passed'"}
_rl6_got = {
    "control": _rl6_rc(_rl6_ok),
    "first fails": _rl6_rc(dict(_rl6_ok, other_suites="false\necho '1 / 1 checks passed'")),
    "killed": _rl6_rc(dict(_rl6_ok, smoke_suite="kill -9 $BASHPID")),
    "unit fails": _rl6_rc(dict(_rl6_ok, unit_suite="echo '1 / 2 checks passed'; return 1")),
}
check("run-tests: run_lanes passes when every lane passes (control)", _rl6_got["control"] == 0,
      repr(_rl6_got))
check("run-tests: run_lanes fails a lane whose first suite failed and whose last passed, a lane "
      "killed before it finished, and a failed unit lane",
      _rl6_got["first fails"] != 0 and _rl6_got["killed"] != 0 and _rl6_got["unit fails"] != 0,
      repr(_rl6_got))
check("route_coverage: data/ is cleared before each suite runs",
      "rmtree" in _rc_loop6 and '"data"' in _rc_loop6,
      "nothing removes data/ inside the suite loop, so the suites that refuse to run against an "
      "existing database will SKIP and the tool will report fewer untested routes than there are")
check("route_coverage: ...and a SKIPped suite stops it reporting at all",
      'startswith("SKIP:")' in _rc_code6 and "refusing to report" in _rc_code6,
      "a suite that printed SKIP and exited 0 would be counted as having covered everything")
_rc_suites6 = sorted(re.findall(r'"([a-z_]+)"',
                                _rc_src6.split("SUITES = (", 1)[1].split(")", 1)[0]))
_repo_suites6 = sorted(os.path.basename(_p)[:-len("_test.py")]
                       for _p in glob.glob(os.path.join(_root, "tests", "*_test.py")))
check("route_coverage: ...and it runs every suite the repo has",
      _rc_suites6 == _repo_suites6,
      "SUITES=%r but tests/ has %r — a suite missing from it makes every route only that suite "
      "covers look untested" % (_rc_suites6, _repo_suites6))
_shutil.rmtree(_rs6_dir, ignore_errors=True)   # run_suite's stub dir, not left per run

# ── the sudo hint has to know WHICH install it is talking about ───────────────────────────────
# It only knew about the root install: "if sudo refuses rather than asking for a password, that
# account has no general sudo entry ... re-run the installer with PANEL_TERMINAL_SUDO=1". On a
# PER-USER install the panel runs as the operator's own account, which on a cloud image usually
# has NOPASSWD:ALL — so sudo neither refuses nor prompts. Reported from a live panel: a full
# `sudo apt full-upgrade` ran to completion underneath that banner.
import pwd as _pwd7
_ts7 = _il6.import_module("panel.ops.terminal_session")
_so7 = _il6.import_module("panel.ops.system_ops")
_saved7 = (_pwd7.getpwuid, _so7._is_system_service)


class _Pw7:
    pw_name = "ubuntu"
    pw_shell = "/bin/bash"


try:
    _pwd7.getpwuid = lambda uid: _Pw7()
    _so7._is_system_service = lambda: False           # per-user install
    _peruser7 = _ts7.sudo_hint(None, True)
    _so7._is_system_service = lambda: True            # root/system install
    _system7 = _ts7.sudo_hint(None, True)
finally:
    (_pwd7.getpwuid, _so7._is_system_service) = _saved7

check("sudo hint: a per-user install is not told sudo will refuse",
      "refuses rather than asking" not in _peruser7,
      "the per-user hint still explains how to enable a sudo that already works: %r" % (_peruser7,))
check("sudo hint: ...it says the shell has whatever sudo that account has",
      "full root" in _peruser7 and "ubuntu" in _peruser7,
      "the per-user hint does not say the terminal may already be root: %r" % (_peruser7,))
check("sudo hint: a SYSTEM install still gets the narrow-grant explanation",
      "PANEL_TERMINAL_SUDO=1" in _system7 and "privileged helper" in _system7,
      "the root-install hint lost the advice that is correct for it: %r" % (_system7,))
check("sudo hint: ...and the two installs are not told the same thing",
      _peruser7 != _system7,
      "both install types render identical text, so one of them is wrong")

# ── a paste the program is not reading must not stop the panel ────────────────────────────────
# os.write on a BLOCKING pty master waits for the foreground program to read it. eventlet greens
# os.write but a blocking descriptor gives it nothing to poll, so the wait is the whole hub, not
# one greenlet — the entire panel stops serving. Measured on this machine: writing 20 KB of
# line-terminated text to a pty whose child was not reading never returned and no other greenlet
# ran at all; 8160 bytes went straight through and 12288 did not.
#
# Fixed by not writing from here AT ALL: write() queues and the pump — the one greenlet that owns
# the descriptor — drains it. The first attempt waited for writability from this side and raised
# "Second simultaneous write on fileno N", which write() caught and turned into a closed session,
# so every keystroke killed the terminal. eventlet allows one greenlet per descriptor per event.
#
# Driven through a thread with a join deadline ON PURPOSE: if this regresses the call never
# returns, and a test that hangs the suite reports "crashed" instead of naming the broken check.
_wt_master, _wt_slave = _pty6.openpty()
_wt_proc = _sp6.Popen([sys.executable, "-c", "import time; time.sleep(30)"],
                      stdin=_wt_slave, stdout=_sp6.DEVNULL, stderr=_sp6.DEVNULL,
                      start_new_session=True)
os.close(_wt_slave)
os.set_blocking(_wt_master, False)
_wt_told = []
_wt_sess = _tsmod.Session("wt", "wt", lambda sid, d: _wt_told.append(d), lambda sid, r: None)
_wt_sess._fd = _wt_master
_wt_done = []


def _wt_run():
    _t0 = _time.time()
    _wt_sess.write(("x" * 79 + "\n") * 250)          # 20 KB: measured above as the blocking size
    _wt_done.append(_time.time() - _t0)


from eventlet.timeout import Timeout as _EvTimeout06  # noqa: E402 - a timed-out green join raises it
_wt_thread = _th6.Thread(target=_wt_run, daemon=True)
_wt_thread.start()
try:
    _wt_thread.join(timeout=10)
except _EvTimeout06:
    # Not Exception: eventlet's green join RAISES eventlet.timeout.Timeout rather than returning
    # quietly, and that class derives from BaseException BY DESIGN so it cannot be swallowed by a
    # generic handler. An exception at module level takes the whole suite down — which is what
    # happened the first two times this guard ran against the regression it exists to catch.
    # Caught by its class, not as BaseException, so a Ctrl-C or SystemExit still stops the run.
    # _wt_done staying empty is what the check below reports.
    pass
check("terminal: a paste the program is not reading RETURNS instead of hanging",
      bool(_wt_done),
      "Session.write did not come back within 10s — writing to the descriptor from here waits on "
      "the whole event loop, not just this session")
check("terminal: ...immediately, because it only queues",
      bool(_wt_done) and _wt_done[0] < 1.0,
      "took %r seconds; the pump owns the descriptor and should be doing the writing" % (_wt_done,))
check("terminal: ...and the session survives it",
      not _wt_sess.closed,
      "writing closed the session — 'Second simultaneous write on fileno N' caught by write() "
      "turns every keystroke into a dead terminal")
# ...and input beyond the bound is refused out loud rather than buffered without limit.
_wt_told[:] = []
_wt_sess.write("y" * (_tsmod._MAX_PENDING_INPUT + 1))
check("terminal: input past the queue bound is dropped WITH a message",
      any("dropped" in _d for _d in _wt_told),
      "input vanished with nothing on screen to say so: %r" % (_wt_told[:2],))
try:
    os.close(_wt_master)
except OSError:
    pass                      # the pump owns it in a real session; here there is no pump
_wt_proc.kill()

# ── a pump that outlives the teardown wait must not leak its session ───────────────────────────
# _close_fd waited for the pump with t.join(timeout=_PUMP_JOIN). Under eventlet on Python 3.13+
# (Ubuntu 26.04) a green join that runs out of time RAISES eventlet.timeout.Timeout instead of
# returning, and that class is a BaseException: it went through _teardown's `except Exception` and
# out of close() before the session left _sessions and before the page was told. The closed
# session then counted against the caps (3 per user, 12 in all) until the panel restarted, and the
# idle sweeper passed over it because it was already closed.
#
# Driven through the REAL pump, wedged where a real one can wedge — inside the output callback,
# which is the socket emit — so it is still running when the teardown's wait runs out. On 3.10 to
# 3.12 the old join returned quietly and this passes either way; the 3.14 leg is where it failed.
_lk_gate, _lk_in_emit, _lk_exits = _th6.Event(), _th6.Event(), []
_LK_WEDGE = 10.0               # how long the wedged pump stays in the callback if nobody frees it


def _lk_output(sid, data):
    _lk_in_emit.set()
    _lk_gate.wait(_LK_WEDGE)


def _lk_session(sid, user, on_output=lambda s, d: None, exits=None):
    s = _tsmod.Session(sid, sid, on_output,
                       (lambda s_, r: exits.append(r)) if exits is not None else (lambda s_, r: None))
    s.user_key = user
    _tsmod._register(s, user)
    return s


_lk_saved_join = _tsmod._PUMP_JOIN
_tsmod._PUMP_JOIN = 0.3
_lk_base = _tsmod.count()
_lk_r, _lk_w = os.pipe()
_lk_sess = _lk_session("leak-sid", "leak-user", _lk_output, _lk_exits)
# The rest of this user's allowance, so the per-user cap is exactly full while the leak is live.
_lk_fill = [_lk_session("leak-fill-%d" % _i, "leak-user")
            for _i in range(_tsmod._MAX_SESSIONS_PER_USER - 1)]
_lk_sess._fd = _lk_r
_lk_sess._pump = _th6.Thread(target=_tsmod._pump_fd, args=(_lk_sess,), daemon=True)
_lk_sess._pump.start()
os.write(_lk_w, b"output the browser is slow to take\n")
_lk_in_emit.wait(5)
_lk_raised, _lk_t0 = None, _time.monotonic()
try:
    _lk_sess.close("closed by the test")
except BaseException as _e:            # eventlet's Timeout: reported below, never ends the part
    _lk_raised = "%s.%s" % (type(_e).__module__, type(_e).__name__)
_lk_took = _time.monotonic() - _lk_t0
_lk_wedged = _lk_in_emit.is_set() and _lk_sess._pump.is_alive()
_lk_left = _tsmod.get("leak-sid")
try:
    _lk_new = _lk_session("leak-new", "leak-user")
    _lk_cap = "registered"
except _tsmod.TerminalError as _e:
    _lk_new, _lk_cap = None, "refused: %s" % _e
check("terminal: the pump was still wedged in the output callback when close() returned "
      "(the checks below are not vacuous)",
      _lk_wedged, "in_emit=%s alive=%s" % (_lk_in_emit.is_set(), _lk_sess._pump.is_alive()))
check("terminal: close() returns when the pump outlives the teardown wait, instead of raising",
      _lk_raised is None,
      "close() raised %s — under eventlet on 3.13+ a green join that times out raises a "
      "BaseException, which _teardown's `except Exception` does not catch" % _lk_raised)
check("terminal: ...and removes the session from the map and tells the page",
      _lk_left is None and _lk_exits == ["closed by the test"],
      "still registered: %r, exit callbacks: %r — a closed session left in _sessions counts "
      "against the caps until the panel restarts" % (_lk_left is not None, _lk_exits))
check("terminal: ...so the user's slot frees: a new terminal registers at the per-user cap",
      _lk_cap == "registered", _lk_cap)
check("terminal: ...giving up on the pump after the wait, not after the whole wedge, and taking "
      "its fd back",
      _lk_took < _LK_WEDGE and _lk_sess._fd is None,
      "close() took %.2fs with _PUMP_JOIN=%.1f and the pump wedged for %.0fs; fd now %r"
      % (_lk_took, _tsmod._PUMP_JOIN, _LK_WEDGE, _lk_sess._fd))

# The same, on EVERY Python: a pump whose timed join raises the way eventlet's green one does on
# 3.13+. close() must not depend on that join returning, so CI's 3.10 and 3.12 legs catch a
# teardown that goes back to joining it — not only the 3.14 leg.


class _LkGreenJoinTimeout(BaseException):
    """What eventlet's green Thread.join(timeout) raises on Python 3.13+ when time runs out."""


class _LkJoinRaises:
    def is_alive(self):
        return True

    def join(self, timeout=None):
        raise _LkGreenJoinTimeout(timeout)


_lk2_exits = []
_lk2_r, _lk2_w = os.pipe()
_lk2 = _lk_session("leak2-sid", "leak2-user", exits=_lk2_exits)
_lk2._fd = _lk2_r
_lk2._pump = _LkJoinRaises()
try:
    _lk2.close("closed by the test")
    _lk2_raised = None
except BaseException as _e:            # reported below, never ends the part
    _lk2_raised = type(_e).__name__
check("terminal: close() does not depend on a timed join of the pump returning (any Python)",
      _lk2_raised is None and _tsmod.get("leak2-sid") is None
      and _lk2_exits == ["closed by the test"] and _lk2._fd is None,
      "raised=%s registered=%s exits=%r fd=%r" % (_lk2_raised, _tsmod.get("leak2-sid") is not None,
                                                   _lk2_exits, _lk2._fd))

# Cleanup. Free the wedged pump and let it retire; whatever the checks above found, nothing from
# here may stay registered for the terminal checks that follow, which count the map.
_lk_gate.set()
_lk_t0 = _time.monotonic()
while _lk_sess._pump.is_alive() and _time.monotonic() - _lk_t0 < 5:
    _time.sleep(0.05)
for _s in _lk_fill + [_lk_new]:
    if _s is not None:
        _s.close("done")
with _tsmod._sessions_lock:
    for _sid, _s in (("leak-sid", _lk_sess), ("leak2-sid", _lk2)):
        if _tsmod._sessions.get(_sid) is _s:
            del _tsmod._sessions[_sid]
for _fd, _owner in ((_lk_w, None), (_lk2_w, None), (_lk_r, _lk_sess), (_lk2_r, _lk2)):
    if _owner is None or _owner._fd == _fd:
        try:
            os.close(_fd)
        except OSError:
            pass  # already closed
_tsmod._PUMP_JOIN = _lk_saved_join

# ...and a pump that DOES retire ends the wait as soon as it returns, which is what the join gave:
# both pumps set the Event on the way out, or every ordinary close would sit out all of _PUMP_JOIN
# and then find the fd already gone. Timed against the real _PUMP_JOIN, for each pump.
_lk3_r, _lk3_w = os.pipe()
_lk3 = _lk_session("leak3-sid", "leak3-user")
_lk3._fd = _lk3_r
_lk3._pump = _th6.Thread(target=_tsmod._pump_fd, args=(_lk3,), daemon=True)
_lk3._pump.start()
_lk_t0 = _time.monotonic()
_lk3.close("done")
_lk3_took = _time.monotonic() - _lk_t0
check("terminal: a pty pump that retires ends the teardown wait at once, and closes its own fd",
      _lk3_took < _tsmod._PUMP_JOIN and _lk3._fd is None,
      "close() took %.2fs with _PUMP_JOIN=%.1f; fd now %r" % (_lk3_took, _tsmod._PUMP_JOIN, _lk3._fd))
os.close(_lk3_w)
if _lk3._fd == _lk3_r:                 # the pump never got to it: the check above has said so
    os.close(_lk3_r)


class _LkChan:
    def recv_ready(self):
        return False

    def exit_status_ready(self):
        return False

    def close(self):
        pass


_lk4 = _lk_session("leak4-sid", "leak4-user")
_lk4._chan = _LkChan()
_lk4._pump = _th6.Thread(target=_tsmod._pump_channel, args=(_lk4,), daemon=True)
_lk4._pump.start()
_lk_t0 = _time.monotonic()
_lk4.close("done")
_lk4_took = _time.monotonic() - _lk_t0
check("terminal: ...and so does an ssh channel pump",
      _lk4_took < _tsmod._PUMP_JOIN,
      "close() took %.2fs with _PUMP_JOIN=%.1f" % (_lk4_took, _tsmod._PUMP_JOIN))
check("terminal: the leak checks left the session map as they found it",
      _tsmod.count() == _lk_base, "count %d, was %d" % (_tsmod.count(), _lk_base))

# ── seven defects an adversarial review of this session's own terminal turned up ──────────────
_ht_js7 = open(os.path.join(_root, "panel", "static", "js", "host_terminal.js"), encoding="utf-8").read()
_ts_src7 = _modsrc("panel/ops/terminal_session.py")
_htr_src7 = _modsrc("panel/routes/host_terminal.py")

# (a) The pump must close the pty master ONLY if it still owned it. os.close sat outside the
# `if sess._fd == fd` claim, so when _close_fd's join timed out and took the fd, the kernel handed
# that NUMBER to the next open() and the pump closed a descriptor belonging to something else. The
# `except OSError` cannot catch it: closing a recycled number succeeds.
# Parsed, not indented: the mutated shape put os.close inside a `try:` at the same indentation as
# the claim's body, so an indentation comparison could not tell the two apart.
_pf_tree7 = _ast6.parse(_ts_src7)
_pf_fn7 = next((n for n in _ast6.walk(_pf_tree7)
                if isinstance(n, _ast6.FunctionDef) and n.name == "_pump_fd"), None)


def _closes_outside_if7(fn):
    """os.close(...) calls in fn that are NOT inside any If."""
    guarded = set()
    for node in _ast6.walk(fn):
        if isinstance(node, _ast6.If):
            for inner in _ast6.walk(node):
                if isinstance(inner, _ast6.Call):
                    guarded.add(id(inner))
    loose = []
    for node in _ast6.walk(fn):
        if isinstance(node, _ast6.Call) and id(node) not in guarded \
           and getattr(node.func, "attr", None) == "close" \
           and getattr(getattr(node.func, "value", None), "id", None) == "os":
            loose.append(node.lineno)
    return loose


_loose7 = _closes_outside_if7(_pf_fn7) if _pf_fn7 else ["_pump_fd not found"]
check("terminal: the pump closes the pty master only inside its ownership claim",
      _pf_fn7 is not None and not _loose7,
      "os.close sits outside `if sess._fd == fd` at %r — there it closes whatever process-wide "
      "descriptor has since been given that number, and `except OSError` cannot see it because "
      "closing a recycled number succeeds" % (_loose7,))

# (b) A failed Popen must not leak the pty pair. open_session's handler calls sess.close(), but
# nothing is attached to the session yet, so every teardown step is a no-op.
_tsmod7 = _il6.import_module("panel.ops.terminal_session")


class _FailRemote7:
    name = "fail"; host = "127.0.0.1"; port = 22; username = "root"
    auth_method = "local"; is_local = True; display_name = "fail"; id = 99


def _open_fds7():
    try:
        return len(os.listdir("/proc/self/fd"))
    except OSError:
        return None


# terminal_session's own handle, never the module (or shim) it holds (review 1013a).
_saved_popen7 = _tsmod7.subprocess
_tsmod7.subprocess = _R20dOver(_saved_popen7, Popen=lambda *a, **k: (_ for _ in ()).throw(BlockingIOError(11, "EAGAIN")))
try:
    _before7 = _open_fds7()
    for _i7 in range(5):
        try:
            _tsmod7.open_session("leak-%d" % _i7, _FailRemote7(), True, user_key=1,
                                 on_output=lambda s, d: None, on_exit=lambda s, r: None)
        except Exception:
            pass  # a failed start raises; the descriptors are what is measured
    _after7 = _open_fds7()
finally:
    _tsmod7.subprocess = _saved_popen7
if _before7 is None or _after7 is None:      # no /proc/self/fd here: a SKIP, never a pass
    skip("terminal: a shell that fails to start leaks no descriptors",
         "cannot list this process's descriptors (/proc/self/fd)")
else:
    check("terminal: a shell that fails to start leaks no descriptors",
          _after7 <= _before7 + 1,
          "five failed opens took the process from %s to %s open descriptors — two per attempt is "
          "a pty pair and a /dev/pts device each time, and the operator's answer to 'could not "
          "start a shell' is to click again" % (_before7, _after7))
check("terminal: ...and leaves no session registered either",
      _tsmod7.count() == 0, "sessions left behind: %d" % _tsmod7.count())

# (b2) A close that lands while the transport is still CONNECTING. The session is registered
# before the opener runs and a paramiko connect can take the whole ssh_timeout; a close in that
# window found nothing attached, and the opener then hung a client and a login shell on a session
# already marked closed. close() is idempotent, so nothing ever released them. Driven through the
# real open_session with the connect stubbed on _core, closing the socket's session mid-connect.
_core_ts7 = _il6.import_module("panel.ops.ssh_manager._core")


class _RaceChan7:
    def __init__(self):
        self.closed = False

    def settimeout(self, _t):
        pass

    def recv_ready(self):
        return False

    def exit_status_ready(self):
        return self.closed

    def resize_pty(self, **_k):
        pass

    def close(self):
        self.closed = True


class _RaceClient7:
    def __init__(self):
        self.closed, self.chan = False, None

    def invoke_shell(self, **_k):
        self.chan = _RaceChan7()
        return self.chan

    def close(self):
        self.closed = True


class _RaceRemote7:
    name = "race"; host = "192.0.2.9"; port = 22; username = "root"
    auth_method = "key"; is_local = False; display_name = "race"; id = 98


def _open_racing7(close_mid_connect):
    made = []

    def _conn(server, force_new=False, pooled=True):
        if close_mid_connect:
            _tsmod7.close_for_sid("race-sid", "the connection closed")
        made.append(_RaceClient7())
        return made[-1]

    saved = _core_ts7.get_connection
    _core_ts7.get_connection = _conn
    raised = sess = None
    try:
        try:
            sess = _tsmod7.open_session("race-sid", _RaceRemote7(), False, user_key=7,
                                        on_output=lambda s, d: None, on_exit=lambda s, r: None)
        except _tsmod7.TerminalError as e:
            raised = e
    finally:
        _core_ts7.get_connection = saved
    return made, raised, sess


_rc_made7, _rc_err7, _rc_sess7 = _open_racing7(True)
_rc_client7 = _rc_made7[0] if _rc_made7 else None
check("terminal: a session closed while connecting releases the client it then got",
      _rc_client7 is not None and _rc_client7.closed
      and _rc_client7.chan is not None and _rc_client7.chan.closed,
      "client closed=%s, shell channel closed=%s — an authenticated SSH connection with a live "
      "login shell stays open to that host until the panel restarts, outside the idle sweeper and "
      "the session caps" % (getattr(_rc_client7, "closed", None),
                            getattr(getattr(_rc_client7, "chan", None), "closed", None)))
check("terminal: ...and open_session reports it rather than handing back a dead session",
      _rc_err7 is not None and _rc_sess7 is None and _tsmod7.count() == 0,
      "raised=%r returned=%r registered=%d — on_term_open then records the host and emits "
      "term_ready for a socket that is gone" % (_rc_err7, _rc_sess7, _tsmod7.count()))
_ok_made7, _ok_err7, _ok_sess7 = _open_racing7(False)
check("terminal: ...while an uninterrupted open keeps its client (positive control)",
      _ok_err7 is None and _ok_sess7 is not None and _ok_made7 and not _ok_made7[0].closed,
      "raised=%r client closed=%s" % (_ok_err7, _ok_made7 and _ok_made7[0].closed))
if _ok_sess7 is not None:
    _ok_sess7.close("done")

# (b3) One socket's map entry must name the session that is actually live on it. close() popped
# by sid, and teardown yields (kill grace, pump join) — so a term_open after the idle sweeper had
# started closing the old shell registered a new one that the old close() then deleted from the
# map. That shell ran on, unreachable by input, the disconnect hook, the sweeper and the caps.
# The yield is stood in for by registering from inside the first teardown step.
_own_a7 = _tsmod7.Session("own-sid", "own-a", lambda s, d: None, lambda s, r: None)
_own_b7 = _tsmod7.Session("own-sid", "own-b", lambda s, d: None, lambda s, r: None)
_own_a7.user_key = _own_b7.user_key = 5
_tsmod7._register(_own_a7, 5)
_own_mid7 = []


def _own_mid_close7():
    try:
        _tsmod7._register(_own_b7, 5)
        _own_mid7.append("registered")
    except _tsmod7.TerminalError as e:
        _own_mid7.append("refused: %s" % e)


_own_a7._close_chan = _own_mid_close7
_own_a7.close("closed after 15 minutes with no input")
check("terminal: a session that finishes closing leaves a newer one on its socket registered",
      _own_mid7 == ["registered"] and _tsmod7.get("own-sid") is _own_b7,
      "during teardown: %r; registered now: %r — the new shell keeps running with nothing "
      "able to reach or close it" % (_own_mid7, getattr(_tsmod7.get("own-sid"), "label", None)))
_own_b7.close("done")
check("terminal: ...while a session's own close still removes it (positive control)",
      _tsmod7.get("own-sid") is None and _tsmod7.count() == 0,
      "left registered: %d" % _tsmod7.count())

_live_a7 = _tsmod7.Session("live-sid", "live-a", lambda s, d: None, lambda s, r: None)
_live_b7 = _tsmod7.Session("live-sid", "live-b", lambda s, d: None, lambda s, r: None)
_live_a7.user_key = _live_b7.user_key = 5
_tsmod7._register(_live_a7, 5)
try:
    _tsmod7._register(_live_b7, 5)
    _live_refused7 = False
except _tsmod7.TerminalError:
    _live_refused7 = True
check("terminal: a second session is refused, not written over a LIVE one on the same socket",
      _live_refused7 and _tsmod7.get("live-sid") is _live_a7,
      "refused=%s, registered=%r — the overwritten shell keeps its pump running and can no "
      "longer be closed" % (_live_refused7, getattr(_tsmod7.get("live-sid"), "label", None)))
_live_a7.close("done")

# (c) One decoder per SESSION, not per chunk: a read boundary lands wherever the kernel puts it,
# so a multi-byte character split across two reads became two replacement characters forever.
# Driven through the REAL pump over a real pty, in two writes with a pause between them so the
# reads genuinely split the character. Calling _decoder.decode() directly tested the decoder and
# passed happily with the pump still decoding each chunk on its own.
_got7 = []
_dm7, _ds7 = _pty6.openpty()
_sess7 = _tsmod7.Session("dec", "dec", lambda sid, d: _got7.append(d), lambda sid, r: None)
_sess7._fd = _dm7
_sess7._pump = _th6.Thread(target=_tsmod7._pump_fd, args=(_sess7,), daemon=True)
_sess7._pump.start()
_raw7 = ("─" * 3).encode("utf-8")           # U+2500, three bytes each
os.write(_ds7, _raw7[:4])                   # boundary falls mid-character
_time.sleep(0.4)
os.write(_ds7, _raw7[4:])
_time.sleep(0.4)
_seen7 = "".join(_got7)
_sess7.close("done")
try:
    os.close(_ds7)
except OSError:
    pass  # already closed
check("terminal: a character split across two reads survives intact",
      "\ufffd" not in _seen7 and _seen7.count("─") == 3,
      "the pump emitted %r — a box-drawing run, an accented name or an emoji in a MOTD arrives "
      "corrupted when each read is decoded on its own" % (_seen7,))

# (d) Teardown must not depend on the audit bookkeeping: _sid_host[sid] is written AFTER
# open_session returns, and the session is registered BEFORE the transport opens.
# To the next top-level def (review 1123): _close_and_audit is top-level, and "\n    @" ran on through the
# functions after it, so a pop moved into a later one still read as inside it.
_cna7 = _htr_src7.partition("\ndef _close_and_audit")[2].split("\ndef ", 1)[0]
_cna_code7 = "\n".join(_l for _l in _cna7.splitlines() if not _l.lstrip().startswith("#"))
check("terminal: a disconnect tears the session down before consulting the audit map",
      "close_for_sid" in _cna_code7 and "_sid_host.pop" in _cna_code7
      and _cna_code7.index("close_for_sid") < _cna_code7.index("_sid_host.pop"),
      "_close_and_audit returns early when there is no _sid_host entry, which is exactly the "
      "state a socket is in while term_open is still connecting — the shell stays up and the "
      "per-user slot stays held")

# (e) The reconnect guard has to actually hold: socket.io reconnects by itself.
# Counted, not searched: `var ... opened = false` is the declaration and must stay, so a bare
# `"opened = false" not in src` matched it and failed against correct code.
_reset7 = [_ln.strip() for _ln in _ht_js7.splitlines()
           if "opened" in _ln and "= false" in _ln.replace("=false", "= false")
           and not _ln.lstrip().startswith(("//", "*"))
           and not _ln.lstrip().startswith("var ")]
# ...and the guard itself is there (review 1123): with the latch deleted nothing assigns false either.
_conn7 = re.sub(r"//[^\n]*", "", _handler_body6("connect") or "")
check("terminal: the reconnect guard is never cleared",
      not _reset7 and re.search(r"if\s*\(\s*opened\s*\)\s*return\b", _conn7) is not None
      and re.search(r"\bopened\s*=\s*true\b", _conn7) is not None,
      "`opened` is reset at %r, so socket.io's own reconnect re-fires the connect handler and "
      "silently opens a SECOND shell while the status line says to reload" % (_reset7,))

# (f) Socket events are not HTTP requests, so before_request never runs for them.
# Comments and docstrings stripped: the explanation beside each guard names the very identifier
# the check looks for, so searching the raw source passed with the guard deleted.
_htr_code7 = re.sub(r'"""(?:.|\n)*?"""', "", _htr_src7)
_htr_code7 = "\n".join(_l for _l in _htr_code7.splitlines() if not _l.lstrip().startswith("#"))
# They ask it through account_guard.held_at_sign_in_gate, shared with the console's socket paths.
from panel.security import account_guard as _ag7  # noqa: E402
check("terminal: the socket events enforce the forced password change themselves",
      re.search(r"\bheld_at_sign_in_gate\(", _htr_code7) is not None
      and re.search(r"\bmust_change_password\b", _ck_inspect.getsource(_ag7.held_at_sign_in_gate).split('"""')[-1]),
      "must_change_password is enforced by an @app.before_request, which a Socket.IO event never "
      "enters — a handed-over temporary password could open a shell")

# (g) ...and per-host access is re-checked while the shell is live, not only when it opened.
_input_body7 = _htr_code7.partition("def on_term_input")[2].split("\n    @", 1)[0]
check("terminal: host access is re-validated during a live session",
      "_still_allowed" in _input_body7
      and re.search(r"\bcan_access_remote\b", _htr_code7) is not None,
      "access is checked only at open, so revoking it leaves the live shell typing into the host")

# (h) ...and on a TIMER, because a shell following a log sends no events at all. smoke_test drives
# sweep_revoked_terminals itself; this pins that register() actually runs it: supervise() is
# handed a function that calls it. From the AST — both names appear in comments and docstrings.
_htr_tree7 = _ast.parse(_htr_src7)
_htr_reg7 = next((n for n in _ast.walk(_htr_tree7)
                  if isinstance(n, _ast.FunctionDef) and n.name == "register"), None)
_htr_inner7 = {n.name: n for n in _ast.walk(_htr_reg7)
               if isinstance(n, _ast.FunctionDef)} if _htr_reg7 else {}


def _calls_name7(node, name):
    return any(isinstance(c, _ast.Call) and isinstance(c.func, _ast.Name) and c.func.id == name
               for c in _ast.walk(node))


_htr_supervised7 = [c.args[1].id for c in _ast.walk(_htr_reg7 or _ast.Module(body=[]))
                    if isinstance(c, _ast.Call) and isinstance(c.func, _ast.Name)
                    and c.func.id == "supervise" and len(c.args) >= 2
                    and isinstance(c.args[1], _ast.Name)]
_htr_sweeps7 = [n for n in _htr_supervised7
                if n in _htr_inner7 and _calls_name7(_htr_inner7[n], "sweep_revoked_terminals")]
check("terminal: register() runs the revocation sweep on a timer",
      bool(_htr_sweeps7),
      "supervised: %r — none calls sweep_revoked_terminals, so a revoked login's shell that is "
      "sent no input streams its output until the 15-minute idle sweep" % (_htr_supervised7,))

# ── the local shell needs a CONTROLLING terminal, not just its own session ────────────────────
# start_new_session=True calls setsid, which is necessary and not sufficient: the child inherits
# the pty slave as a descriptor rather than opening it, so it ends up with no controlling terminal
# at all. No controlling terminal means no foreground process group, which means the line
# discipline has nobody to deliver SIGINT to — Ctrl-C does nothing.
#
# It read as working because bash only warns ("cannot set terminal process group", "no job control
# in this shell") and carries on. fish refuses and exits, which is how it was finally noticed. The
# child now issues TIOCSCTTY in preexec_fn, after setsid.
#
# Driven with bash for predictable job control, and every wait is bounded so a regression fails
# instead of hanging the suite.
_ctty_saved7 = _tsmod7._login_shell
_tsmod7._login_shell = lambda: "/bin/bash"
# A real `bash -l` starts below: in a throwaway HOME with history off and no user scope (review 1123), so
# it reads no profile of the developer's and its SIGHUP teardown writes nothing to their ~/.bash_history.
_ctty_scope7, _ctty_env7 = _tsmod7._user_scope_argv, {_k: os.environ.get(_k) for _k in ("HOME", "HISTFILE")}
_ctty_home7 = _tempfile.mkdtemp(prefix="ctty-home-")
_tsmod7._user_scope_argv = lambda: []
os.environ.update(HOME=_ctty_home7, HISTFILE=os.devnull)
_ctty_out7 = []
# ...and with SIGINT IGNORED in this process, on purpose. An ignored disposition survives fork and
# exec and bash hands it to every job, so a panel started with it ignored (from a script, with `&`)
# gave the local terminal jobs that ^C could not stop. This check failed exactly that way whenever
# the suite itself was launched in the background, and passed in the foreground. The child now
# resets it; ignoring it here makes the check cover that reset on every run instead of by launch.
import signal as _ctty_sig7
_ctty_sigint7 = _ctty_sig7.signal(_ctty_sig7.SIGINT, _ctty_sig7.SIG_IGN)


class _CttyRemote7:
    name = "ctty"; is_local = True; display_name = "ctty"; id = 1


try:
    _ctty_sess7 = _tsmod7.open_session("ctty-sid", _CttyRemote7(), True, user_key=1,
                                       on_output=lambda s, d: _ctty_out7.append(d),
                                       on_exit=lambda s, r: None)

    def _ctty_children7():
        _r = _sh_sub.run(["pgrep", "-P", str(_ctty_sess7._proc.pid)],
                         capture_output=True, text=True)
        return [_x for _x in _r.stdout.split() if _x]

    _t0_7 = _time.time()
    while _time.time() - _t0_7 < 5 and not "".join(_ctty_out7):
        _time.sleep(0.2)
    try:
        with open("/proc/%d/environ" % _ctty_sess7._proc.pid, "rb") as _fh7:
            _ctty_shell_env7 = set(_fh7.read().split(b"\0"))
    except OSError:
        _ctty_shell_env7 = set()
    check("terminal: (setup) the test's login shell runs in a throwaway HOME with history off",
          {("HOME=" + _ctty_home7).encode(), ("HISTFILE=" + os.devnull).encode()} <= _ctty_shell_env7,
          "HOME/HISTFILE of the shell: %r" % sorted(_e for _e in _ctty_shell_env7 if _e.startswith((b"HOME=", b"HISTFILE="))))
    # A SOURCE gate, deliberately, and the reason is worth stating: no behavioural probe on this
    # machine can tell the fix from its absence. setsid detaches the child from any controlling
    # terminal, but a session leader that then OPENS a tty acquires it — so bash and dash both end
    # up with one either way, and /proc/<pid>/stat's tty_nr reads non-zero in both cases
    # (measured: 34823 with the preexec_fn and 34823 without). fish is the one that notices,
    # because it calls tcgetpgrp before that acquisition happens, and it exits: "No TTY for
    # interactive shell". Testing that would mean requiring fish on every runner.
    #
    # So this pins the mechanism rather than pretending to observe its effect, and the checks
    # below stay as an end-to-end "the terminal works and job control functions" pass — they are
    # not a guard for THIS fix and are not labelled as one.
    _open_local_src7 = _ts_src7.partition("def _open_local")[2].split("\ndef ", 1)[0]
    check("terminal: the local shell is given a controlling terminal before exec",
          "TIOCSCTTY" in _open_local_src7 and "preexec_fn=" in _open_local_src7,
          "setsid alone leaves the child with no controlling terminal, so there is no foreground "
          "process group for the line discipline to send SIGINT to — bash carries on with a "
          "warning, fish exits outright")

    _ctty_sess7.write("sleep 120\n")
    _t0_7 = _time.time()
    while _time.time() - _t0_7 < 6 and not _ctty_children7():
        _time.sleep(0.2)
    _ctty_started7 = _ctty_children7()
    check("terminal: ...a foreground job really starts (the next check needs one)",
          bool(_ctty_started7),
          "nothing was running, so the Ctrl-C check below would pass against a dead shell")

    def _ctty_is_fg7(pids):
        """Is one of `pids` the job itself yet, holding the terminal's foreground? bash forks the
        job, hands it the terminal (tcsetpgrp), and only then does the child reset its signal
        handlers and exec `sleep`. A ^C before the exec lands on bash's own handler in the forked
        child (or on bash's group, before the tcsetpgrp) and the job never sees it: the check
        below failed on a loaded machine with nothing wrong in the code."""
        for _p in pids:
            try:
                with open("/proc/%s/stat" % _p) as _fh:
                    _raw = _fh.read()
                _comm = _raw[_raw.index("(") + 1:_raw.rindex(")")]
                _st = _raw[_raw.rindex(")") + 1:].split()
            except (OSError, ValueError):
                continue
            # After the comm: state ppid pgrp session tty_nr tpgid.
            if _comm == "sleep" and len(_st) > 5 and _st[2] == _st[5]:
                return True
        return False

    _t0_7 = _time.time()
    while _time.time() - _t0_7 < 6 and not _ctty_is_fg7(_ctty_children7()):
        _time.sleep(0.1)
    _ctty_sess7.write("\x03")
    _t0_7 = _time.time()
    while _time.time() - _t0_7 < 6 and _ctty_children7():
        _time.sleep(0.2)
    check("terminal: ...and Ctrl-C interrupts it",
          bool(_ctty_started7) and not _ctty_children7(),
          "the job %r survived Ctrl-C — without a controlling terminal the line discipline has no "
          "foreground process group to signal, and with SIGINT left ignored from the panel's own "
          "launch the job ignores it" % (_ctty_started7,))
finally:
    _tsmod7._login_shell = _ctty_saved7
    _ctty_sig7.signal(_ctty_sig7.SIGINT, _ctty_sigint7)
    try:
        _tsmod7.close_for_sid("ctty-sid", "test over")
    except Exception:
        pass  # cleanup only
    _tsmod7._user_scope_argv = _ctty_scope7
    for _k7, _v7 in _ctty_env7.items():
        if _v7 is None:
            os.environ.pop(_k7, None)
        else:
            os.environ[_k7] = _v7
    _shutil.rmtree(_ctty_home7, ignore_errors=True)

# ── the update card's count and its list must be the same set ─────────────────────────────────
# Reported from a live panel: "Update available: v0.10.0-alpha (1 commit behind)" with no commits
# listed underneath. The count came from the RAW log and the list from the runtime-filtered one —
# `len(rc_log) or behind_target` used the filtered number when it had one and the unfiltered
# number when it did not — so an update made only of test or tooling commits announced itself and
# then had nothing to show.
#
# `git` is STUBBED. The suites run in a throwaway tree built from `git ls-files`, which carries no
# .git at all, so every git call there fails and returns nothing — the first version of this asked
# the real repo for a real range and "no runtime commits" passed because the answer was empty for
# the wrong reason.
_uc_saved7 = _so6._git
_UC_LOG7 = ("bf64153\tMeasure the routes nothing enters (#327)\n"
            "tests/smoke_test.py\n"
            "tools/route_coverage.py\n")
try:
    _so6._git = lambda *a, **k: (_UC_LOG7, "", 0)
    _uc_filtered7 = _so6._runtime_changelog("HEAD..origin/main")
    _uc_all7 = _so6._runtime_changelog("HEAD..origin/main", runtime_only=False)
finally:
    _so6._git = _uc_saved7
check("update card: a commit touching only tests and tooling is dropped by the runtime filter",
      _uc_filtered7 == [],
      "expected no runtime commits, got %r" % (_uc_filtered7,))
check("update card: ...but it can still be listed when that is all there is",
      len(_uc_all7) == 1 and _uc_all7[0].startswith("bf64153"),
      "the unfiltered changelog is %r — with nothing to list, the card shows a count it cannot "
      "explain" % (_uc_all7,))
# ...and the two fields are built from ONE name, so they cannot drift apart again.
_ucs7 = _modsrc("panel/ops/system_ops.py")
# The function only, not the rest of the file. Both of its paths (a tracked non-default branch, and
# the verified target) carry their own fallback, and this text reads the first match, which is the
# non-default one: part157 drives both paths, which is what holds the verified path's fallback.
_uc_body7 = _ucs7.partition("def _compute_update_status")[2].split("\ndef ", 1)[0]
_uc_code7 = "\n".join(_l for _l in _uc_body7.splitlines() if not _l.lstrip().startswith("#"))
_uc_behind7 = re.search(r'"behind":\s*len\((\w+)\)', _uc_code7)
_uc_changes7 = re.search(r'"changes":\s*(\w+)\[', _uc_code7)
# The name check alone does NOT catch this — reverting the fix leaves both fields reading the same
# variable and only removes the fallback, so it passed against the bug. What has to be pinned is
# that the list the card shows falls back to the unfiltered log when the filtered one is empty.
check("update card: an update with no runtime commits still has something to show",
      "runtime_only=False" in _uc_code7,
      "_compute_update_status never asks for the unfiltered changelog, so an update made only of "
      "docs, tests or tooling reports a count with an empty list underneath it")
check("update card: the count and the changelog are built from the same list",
      _uc_behind7 is not None and _uc_changes7 is not None
      and _uc_behind7.group(1) == _uc_changes7.group(1),
      "behind counts %r while changes lists %r — whichever is filtered differently is the one the "
      "operator cannot reconcile"
      % (_uc_behind7 and _uc_behind7.group(1), _uc_changes7 and _uc_changes7.group(1)))

# ── a HOLD does not report "Already up to date" ─────────────────────────────────────────────────
# When the pinned commit cannot be verified, install.sh keeps the checkout where it is (a hold) and
# takes the no-op branch. That branch ended "Already up to date", exit 0 — so a deploy log or the
# panel's update log read as a successful update to a commit that was never installed. That last
# line is update_noop_line (the branch's own call to it is checked with the update-card chain),
# run here as written in install.sh, both ways, with only UPD_WHY set: the reason
# _choose_update_target gives (UPD_HOLD_WHY) is checked there too, end to end.
import subprocess as _hold_sub                                                    # noqa: E402
_hold_src = open(os.path.join(_root, "install.sh"), encoding="utf-8").read()
# Anchored on the definition, so a mutation of the condition itself fails the checks below
# instead of crashing the suite before they run.
_hold_i = _hold_src.find("\nupdate_noop_line() {\n")
_hold_j = _hold_src.find("\n}\n", _hold_i) if _hold_i >= 0 else -1
_hold_block = (_hold_src[_hold_i:_hold_j + len("\n}\n")] + "update_noop_line\n"
               if _hold_j >= 0 else "false\n")


def _hold_run(why):
    _prog = ('warn() { echo "WARN $*"; }; ok() { echo "OK $*"; }\n'
             'UPD_WHY=%s; TARGET_SHA=0123456789abcdef0123456789abcdef01234567\n'
             'PANEL_UPDATE_REF=feedfacefeedfacefeedfacefeedfacefeedface; DEFAULT_BRANCH=main\n'
             'FROM_VER=1.2.3\n' % why) + _hold_block
    return _hold_sub.run(["bash", "-c", _prog], capture_output=True, text=True).stdout


_hold_out, _hold_pin = _hold_run("hold"), _hold_run("pin")
check("install.sh: a hold ends with 'Not updated' naming the pin, never 'Already up to date'",
      _hold_out.startswith("WARN Not updated: held at 0123456789")
      and "feedfacefeedface" in _hold_out and "Already up to date" not in _hold_out, _hold_out)
check("install.sh: ...while a checkout that really is current still says 'Already up to date'",
      _hold_pin.startswith("OK Already up to date (version 1.2.3)"), _hold_pin)


# ── the helper's exit line when the installer never gave a status of its own ─────────────────────
# _run_installer_to's two exception branches: its 30-minute timeout, and an installer it could not
# start (resolve() found no bash). The update card and the debug report find the line by its
# leading number (_INSTALLER_EXIT_RE), so both must still START with one, or the run reads as
# "running" for good. Driven through the helper's own function and the panel's own parser.
import subprocess as _rit_sp                                                        # noqa: E402
import types as _rit_types                                                          # noqa: E402


def _rit_outcome(run=None, resolve=None):
    _saved = (_helper.subprocess, _helper.resolve)
    _helper.subprocess = _rit_types.SimpleNamespace(
        Popen=run, TimeoutExpired=_rit_sp.TimeoutExpired, STDOUT=_rit_sp.STDOUT)
    _helper.resolve = resolve or (lambda prog: "/bin/bash")
    try:
        _line = "=== installer exit %s ===" % _helper._run_installer_to(None, "/", {})
    except Exception as _e:               # reported by the check, never ends the part
        return {"raised": repr(_e)}
    finally:
        _helper.subprocess, _helper.resolve = _saved
    return dict(SO._update_log_outcome(["=== panel self-update ===", _line]), line=_line)


class _RitSlow(_rit_sp.Popen):
    """A real process that is still running when the helper's 30 minutes are up."""

    def wait(self, timeout=None):
        if timeout == 1800:
            raise _rit_sp.TimeoutExpired(self.args, timeout)
        return super().wait(timeout)


def _rit_timeout(*a, **k):
    return _RitSlow(["sleep", "60"], start_new_session=True)  # nosec B603 B607 - fixed argv


def _rit_nobash(prog):
    raise FileNotFoundError(prog)


_rit_to = _rit_outcome(run=_rit_timeout)
_rit_nr = _rit_outcome(run=_rit_timeout, resolve=_rit_nobash)
check("self-update card: an installer the helper stopped at its timeout, or could not start, still "
      "ends the log on a status the card reads as failed (124, 127)",
      _rit_to.get("outcome") == "failed" and _rit_to.get("exit_code") == 124
      and _rit_nr.get("outcome") == "failed" and _rit_nr.get("exit_code") == 127,
      repr((_rit_to, _rit_nr)))

# ...and every git above read only the repository's own config. Read with a planted ~/.gitconfig and XDG
# config (review 1022b: on CI's runner, which has neither, it was empty with the line at the top of this
# part deleted, and passed), and a planted system config (review 1022c: with no /etc/gitconfig, as here and
# on CI, the NOSYSTEM half could be deleted and this stayed green): only the setting above keeps them out,
# on any machine.
_r35d_home06 = _tempfile.mkdtemp(prefix="lgsm-unit-r35d-home06-")
os.makedirs(os.path.join(_r35d_home06, "git"))
_r36d_sys06 = os.path.join(_r35d_home06, "sysconfig")
for _r35d_f06 in (os.path.join(_r35d_home06, ".gitconfig"), os.path.join(_r35d_home06, "git", "config"), _r36d_sys06):
    with open(_r35d_f06, "w", encoding="utf-8") as _r35d_fh06:
        _r35d_fh06.write("[r35d]\n\tprobe = 1\n")
_r34d_git_origins = sorted({_l.split("\t", 1)[0] for _l in _sp.run(
    ["git", "config", "--list", "--show-origin"], capture_output=True, text=True, cwd="/",
    env=dict(os.environ, HOME=_r35d_home06, XDG_CONFIG_HOME=_r35d_home06,
             GIT_CONFIG_SYSTEM=_r36d_sys06)).stdout.splitlines()})
_shutil.rmtree(_r35d_home06, ignore_errors=True)
check("part06: the git it runs reads no global or system config, as on CI's runner",
      _r34d_git_origins == [] or all(_o.startswith("command line:") for _o in _r34d_git_origins),
      repr(_r34d_git_origins))
for _r34d_k, _r34d_v in _r34d_git_saved.items():
    if _r34d_v is None:
        os.environ.pop(_r34d_k, None)
    else:
        os.environ[_r34d_k] = _r34d_v
