"""Part 347 of the unit suite: the installer, the update and the uninstaller at the edge of what the panel owns.

1. install.sh as root, on a fresh install: a run the panel started never takes that path at all; a run by hand
   clones into a folder only root can reach, hands the tree over as the panel's account, and runs the venv's pip
   as that account; a tree that is away for the instant it is looked at is not read as root's; an update never
   clones. Controls: a person's first install, an install over a kept data/, a failed one that can be retried.
2. install.sh's rollback after a failed health check: the service stops before anything is removed, a -wal or -shm
   that is not the snapshot's goes, a failing chown or a stop half-way does not leave the panel down.
3. uninstall.sh on a machine that hosts websites: it says they stop working before it asks, and names what it leaves.
4. The helper's 30-minute limit on the installer: it is asked to stop and gets to finish its own recovery.
5. install.sh: a second run while one is working stops, a nested one does not, nothing left over blocks the next.
6. and 7. The update check: commits signed as maintenance use up none of its questions to GitHub, and decide nothing.
8. The port in the setup link: the one the running panel wrote down, never a stale one.
9. uninstall.sh over a panel folder that is a link: the folder it names goes too, or is named.
10. install.sh as root on a host with someone's own panel: the command it prints works from root's shell.

HOW IT RUNS. The installer's own blocks and functions, cut out of install.sh and run under bash in a throwaway
folder: `id` answers as root, `sudo -u X` runs the rest as this account and records X in ACCT, `git` and `python3`
are recorded instead of run. Nothing here reads or writes /etc, a real install, sudo or the network.
"""
import atexit as _atexit347
import os
import pwd as _pwd347
import shutil as _shutil347
import socket as _sock347
import subprocess as _sp347  # nosec B404 - bash over the repo's own scripts, in a throwaway folder
import sys as _sys347
import tempfile as _tf347
import time as _time347
from types import SimpleNamespace as _NS347

from unit.part01 import _root, check
from unit.part05 import _helper as _helper347
from panel.core import config as _cfg347
from panel.ops import system_ops as _so347

_TMP347 = _tf347.mkdtemp(prefix="p347-")
_atexit347.register(_shutil347.rmtree, _TMP347, True)
_ME347 = _pwd347.getpwuid(os.getuid()).pw_name


def _read347(*rel):
    with open(os.path.join(_root, *rel), encoding="utf-8") as fh:
        return fh.read()


_INS347 = _read347("install.sh")


def _fn347(src, *names):
    """The text of each shell function in `names`, or one that says it is missing."""
    out = ""
    for name in names:
        i = src.find("\n%s() {" % name)
        line = src[i + 1:src.find("\n", i + 1) + 1]
        if i < 0:
            out += "%s() { echo MISSING %s; }\n" % (name, name)
        else:
            out += line if line.endswith("}\n") else src[i + 1:src.index("\n}\n", i) + 3]
    return out


def _cut347(src, start, end):
    """The text from `start` up to `end`; "exit 97" when either is not there."""
    i = src.find(start)
    j = src.find(end, i + 1) if i >= 0 else -1
    return src[i:j] if j >= 0 else "exit 97\n"


def _bash347(script, cwd, env=None, timeout=60):
    """Run `script` under bash in `cwd`; (exit status, everything it printed)."""
    base = {k: v for k, v in os.environ.items() if not k.startswith(("PANEL_", "SUDO_"))}
    r = _sp347.run(["bash", "-c", script], cwd=cwd, env=dict(base, **(env or {})),  # nosec B603 B607
                   stdout=_sp347.PIPE, stderr=_sp347.STDOUT, text=True, stdin=_sp347.DEVNULL, timeout=timeout,
                   start_new_session=True, check=False)
    return r.returncode, r.stdout


def _dir347(tag):
    d = os.path.join(_TMP347, tag)
    os.makedirs(d)
    return d


def _put347(path, text, mode=0o600):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.chmod(path, mode)  # nosemgrep: insecure-file-permissions - stand-ins this part runs


def _text347(*path):
    try:
        with open(os.path.join(*path), encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return None


def _mode347(*path):
    try:
        return os.stat(os.path.join(*path)).st_mode & 0o777
    except OSError:
        return None


def _ls347(*path):
    """The names in a folder, or None when it is not there."""
    try:
        return sorted(os.listdir(os.path.join(*path)))
    except OSError:
        return None


# ════════════════════════════════════════════════════════════════════════════════════════════
# 1. install.sh: root on the fresh path
# ════════════════════════════════════════════════════════════════════════════════════════════
_SAY347 = ("ok() { echo \"OK $*\"; }\nwarn() { echo \"WARN $*\"; }\ninfo() { echo \"INFO $*\"; }\n"
           "die() { echo \"DIE $*\"; exit 1; }\n")
_ASROOT347 = _SAY347 + r"""
id() {
    if [ "$#" -eq 1 ] && [ "$1" = -u ]; then echo 0; else command id "$@"; fi
}
sudo() { local who="$2"; shift 2; ACCT="$who" "$@"; }
install() { mkdir -p -- "${!#}"; }
"""
_DECIDE347 = _cut347(_INS347, "\n# ── Is this a fresh install or an update of an existing one? ──",
                     "\n# ═════════════════════════════════════════════════════════\n# UPDATE PATH")
_PLACE347 = 'MOVED_DIR="panel/install"\n' + _fn347(_INS347, "_tree_file", "panel_file")


def _decide347(tag, tree=True, **env):
    """The installer's fresh-or-update decision over a panel folder (or none): what it answered."""
    d = _dir347(tag)
    if tree:
        _put347(os.path.join(d, "panel", "app.py"), "# app\n")
    _put347(os.path.join(d, "unit"), "[Service]\n")
    return _bash347("set -euo pipefail\nPANEL_DIR=%s/panel\nUNIT_FILE=%s/unit\nPANEL_USER=%s\nRUN_AS_ROOT=%s\n" %
                    (d, d, _ME347, env.pop("ROOT", "1"))
                    + _ASROOT347 + _PLACE347 + _fn347(_INS347, "_panel_started_run") + _DECIDE347
                    + "\necho \"WENT-ON IS_UPDATE=${IS_UPDATE}\"\n", d, env)


_d347 = _decide347("d-self", tree=False, PANEL_SELF_UPDATE="1")
check("install.sh: an update the panel started that finds no install stops there, and never installs afresh",
      _d347[0] == 1 and "nothing to update" in _d347[1] and "WENT-ON" not in _d347[1], repr(_d347))
_d347 = _decide347("d-uid", tree=False, SUDO_UID=str(os.getuid()))
check("install.sh: ...nor does a root run whose sudo came from the panel's own account",
      _d347[0] == 1 and "WENT-ON" not in _d347[1], repr(_d347))
_d347 = _decide347("d-user", tree=False, PANEL_SELF_UPDATE="1", ROOT="0")
check("install.sh: ...nor one on a per-user install", _d347[0] == 1 and "WENT-ON" not in _d347[1], repr(_d347))
_d347 = [_decide347("d-hand", tree=False), _decide347("d-hand-user", tree=False, SUDO_UID=str(os.getuid()), ROOT="0"),
         _decide347("d-upd", PANEL_SELF_UPDATE="1")]
check("install.sh: ...while a first install by hand goes on, for a person who used sudo to become the account too, "
      "and an update the panel started of an install that is there goes on as an update (controls)",
      [o.strip().rsplit("\n", 1)[-1] for _rc, o in _d347] == ["WENT-ON IS_UPDATE=0"] * 2 + ["WENT-ON IS_UPDATE=1"],
      repr(_d347))

_FRESH_FNS347 = _PLACE347 + _fn347(
    _INS347, "_panel_ids", "_panel_cannot_write", "_r26a_fixed_target", "_panel_dir_fixed", "_r42i_tree_owner",
    "fetch_code", "_panel_dir_has_code", "_fresh_fetch", "_fresh_fetch_staged", "_fresh_hand_over",
    "_fresh_stage_done", "_fresh_abort", "install_deps", "_lock_left_out")
# The fresh path's own lines, from its first fetch to the end of the dependency step.
_FRESH347 = _cut347(_INS347, '\ninfo "[1/4] Fetching the panel into', "\nensure_password_list")
# What a clone or the venv step leaves: a panel tree whose pip records which account ran it.
_FAKES347 = r"""
_check_fresh_clone_signed() { :; }
_venv_stale() { return 1; }
_pip_check_deps() { return 0; }
stat() {   # a folder root made (listed in $ROOTS) reads as root's, everything else as it is
    local out; out="$(command stat "$@")" || return $?
    if grep -qxF -- "${!#}" "$ROOTS" 2>/dev/null; then
        out="$(printf '%s\n' "$out" | sed -E "s/\b$(command id -u)\b/0/g; s/\b$(command id -un)\b/root/g")"
    fi
    printf '%s\n' "$out"
}
git() {
    [ "$1" = clone ] || return 0
    echo "CLONE ${ACCT:-root} ${!#}" >> "$LOG"
    mkdir -p -- "${!#}"; echo "${!#}" >> "$ROOTS"
    cp -r "$TREE"/. "${!#}"/
}
python3() {
    case " $* " in *" -m venv "*) ;; *) command python3 "$@"; return ;; esac
    echo "VENV ${ACCT:-root} ${!#}" >> "$LOG"
    [ -z "${VENV_FAILS:-}" ] || return 7
    mkdir -p "${!#}/bin"
    printf '#!/bin/bash\necho "PIP ${ACCT:-root}" >> %s\n' "$LOG" > "${!#}/bin/pip"
    chmod 700 "${!#}/bin/pip"
}
"""


def _fresh347(tag, setup="", **env):
    """The fresh path up to its dependencies over a home the panel's account owns; (rc, output, log, home)."""
    d = _dir347(tag)
    home, tree, log = os.path.join(d, "home"), os.path.join(d, "tree"), os.path.join(d, "log")
    os.makedirs(home)
    for f in ("app.py", "requirements.txt", ".git/HEAD"):
        _put347(os.path.join(tree, f), "# %s\n" % f)
    rc, out = _bash347(
        "set -euo pipefail\nPANEL_DIR=%s/linuxgsm-panel\nHELPER_DIR=%s/lib\nPANEL_USER=%s\nRUN_AS_ROOT=1\nSRC=''\n"
        "DEFAULT_BRANCH=main\nREPO_URL=x\n_CODE_FETCHED=0\n" % (home, d, _ME347)
        + _ASROOT347 + _FAKES347 + _FRESH_FNS347 + "FRESH_STAGE=''\n_FRESH_MADE=0\n" + setup + _FRESH347
        + "\necho \"STAGE=${FRESH_STAGE}\"\n_fresh_stage_done\necho FINISHED\n", d,
        dict({"LOG": log, "ROOTS": os.path.join(d, "roots"), "TREE": tree}, **env))
    return rc, out, (_text347(log) or "").splitlines(), home


def _stages347(home):
    return _ls347(os.path.dirname(home), "lib") or []


_f347 = _fresh347("f-new")
_pd347 = os.path.join(_f347[3], "linuxgsm-panel")
_clones347 = [ln.split(" ", 2)[1:] for ln in _f347[2] if ln.startswith("CLONE")]
check("install.sh: a fresh root install clones where only root can write, never into the folder in the panel "
      "account's home", len(_clones347) == 1 and _clones347[0][0] == "root"
      and not _clones347[0][1].startswith(_f347[3]) and _clones347[0][1].startswith(os.path.dirname(_f347[3])),
      repr(_f347))
check("install.sh: ...and builds the venv and runs its pip as the panel's account, never as root",
      [ln.split()[:2] for ln in _f347[2] if not ln.startswith("CLONE")]
      == [["VENV", _ME347], ["PIP", _ME347]], repr(_f347))
check("install.sh: ...and the panel's folder then holds the whole tree, with nothing of root's left behind (control)",
      _f347[0] == 0 and _f347[1].endswith("FINISHED\n") and os.path.isfile(os.path.join(_pd347, ".git", "HEAD"))
      and os.path.isfile(os.path.join(_pd347, "app.py")) and _stages347(_f347[3]) == [], repr(_f347[:2]))

_KEEP347 = 'mkdir -p "${PANEL_DIR}/data"; echo kept > "${PANEL_DIR}/data/config.json"\n'
_f347 = _fresh347("f-data", setup=_KEEP347)
_kept347 = os.path.join(_f347[3], "linuxgsm-panel", "data", "config.json")
check("install.sh: a panel folder holding only data/ is installed around, and its data stays (control)",
      _f347[0] == 0 and _text347(_kept347) == "kept"
      and os.path.isfile(os.path.join(_f347[3], "linuxgsm-panel", "app.py")), repr(_f347))
_f347 = _fresh347("f-fail", setup=_KEEP347, VENV_FAILS="1")
check("install.sh: a fresh install that fails takes its own code out again and keeps data/, so running it again is "
      "a first install", _f347[0] == 7 and _ls347(_f347[3], "linuxgsm-panel") == ["data"]
      and _stages347(_f347[3]) == [] and "Run it again" in _f347[1], repr((_f347, _stages347(_f347[3]))))
_f347 = _fresh347("f-code", setup='mkdir -p "${PANEL_DIR}"; echo x > "${PANEL_DIR}/notes.txt"\n')
check("install.sh: root does not clone over a folder of the panel account's that holds something else, and says so",
      _f347[0] == 1 and not _f347[2] and "does not clone into a folder" in _f347[1], repr(_f347))
_f347 = _fresh347("f-left", setup='mkdir -p "${PANEL_DIR}"; echo x > "${PANEL_DIR}/app.py"\n'
                  'echo "${PANEL_DIR}" >> "$ROOTS"\n')
_aside347 = [n for n in os.listdir(_f347[3]) if ".unfinished-" in n]
check("install.sh: a root-owned folder an unfinished install left there is moved aside, not used, and named",
      _f347[0] == 0 and len(_aside347) == 1 and _aside347[0] in _f347[1]
      and [c for c in _f347[2] if c.startswith("PIP")] == ["PIP " + _ME347], repr(_f347))


def _away347(tag, body):
    """Run install_deps/fetch_code as root over a tree that is not at its place when it is looked at."""
    d = _dir347(tag)
    log = os.path.join(d, "log")
    _put347(log, "")
    rc, out = _bash347("set -euo pipefail\nPANEL_DIR=%s/home/linuxgsm-panel\nPANEL_USER=%s\nSRC=''\nREPO_URL=x\n"
                       "DEFAULT_BRANCH=main\nmkdir -p %s/home\n" % (d, _ME347, d)
                       + _ASROOT347 + _FAKES347 + _FRESH_FNS347 + body, d,
                       {"LOG": log, "ROOTS": os.path.join(d, "roots"), "TREE": d})
    return rc, out, (_text347(log) or "").splitlines()


_a347 = _away347("a-deps", "install_deps || true\n")
check("install.sh: a panel folder that is away for the moment its owner is read is not taken for root's: the "
      "venv's pip still runs as the panel's account",
      [ln.split()[:2] for ln in _a347[2]] == [["VENV", _ME347], ["PIP", _ME347]], repr(_a347))
_a347 = _away347("a-swap", 'mkdir -p "${PANEL_DIR}"; echo "${PANEL_DIR}" >> "$ROOTS"\ninstall_deps || true\n')
check("install.sh: ...nor is a root-owned folder in that account's home, which it can swap",
      [ln.split()[:2] for ln in _a347[2]] == [["VENV", _ME347], ["PIP", _ME347]], repr(_a347))
_a347 = _away347("a-fetch", "fetch_code\n")
check("install.sh: an update whose checkout went away part-way clones nothing as root and makes no folder",
      _a347[0] == 1 and not _a347[2] and "DIE" in _a347[1]
      and not os.path.exists(os.path.join(_TMP347, "a-fetch", "home", "linuxgsm-panel")), repr(_a347))

_STAGE347 = _fn347(_INS347, "_checkout_is_roots", "stage_root_source")


def _staged347(tag, staged):
    """The bytes root stages for the helper with a tree in its own staging folder and another in the home."""
    d = _dir347(tag)
    _put347(os.path.join(d, "home", "linuxgsm-panel", "tools", "panel-helper"), "THE PANEL'S\n")
    _put347(os.path.join(d, "lib", ".fresh.x", "tree", "tools", "panel-helper"), "ROOT'S\n")
    return _bash347("set -uo pipefail\nPANEL_DIR=%s/home/linuxgsm-panel\nHELPER_DIR=%s/lib\nPANEL_USER=%s\nH_SUDO=''\n"
                    "FRESH_STAGE=%s\n" % (d, d, _ME347, d + "/lib/.fresh.x" if staged else "''")
                    + _ASROOT347 + "find() { :; }\nchown() { :; }\n_operator_src() { return 1; }\n"
                    "root_source_commit() { return 1; }\n" + _fn347(_INS347, "_panel_ids", "_panel_cannot_write",
                                                                    "_panel_dir_fixed") + _STAGE347
                    + 'cat "$(stage_root_source tools/panel-helper panel-helper)" </dev/null\n', d)


_s347 = _staged347("s-yes", True), _staged347("s-no", False)
check("install.sh: a fresh install takes root's own pieces from root's staging folder, and with none there never "
      "straight from a tree the panel's account can swap",
      _s347[0][1] == "ROOT'S\n" and "THE PANEL'S" not in _s347[1][1], repr(_s347))
_PIP347 = ('pip() { case " $* " in *" --no-cache-dir "*) ;; *) echo "WARNING: The directory is not owned or is not writable'
           ' by the current user.";; esac; echo "$LINE"; }\n' + _fn347(_INS347, "_pip_check_deps") + "_pip_check_deps pip\n")
_p347 = [_bash347(_PIP347, _TMP347, {"LINE": line}) for line in
         ("No broken requirements found.", "flask 3 requires jinja2, which is not installed.")]
check("install.sh: pip's warning about a home its account cannot write is not read as a missing package, while a "
      "missing one still is (control)", [rc for rc, _o in _p347] == [0, 1], repr(_p347))
check("install.sh: the fresh path drops its staging folder only after the last root-owned piece came from it",
      0 < _INS347.index("\n    install_recovery_command\n    _fresh_stage_done")
      < _INS347.index("\n    # Own everything as the service user"), "")


# ════════════════════════════════════════════════════════════════════════════════════════════
# 2. install.sh: the rollback after a failed health check
# ════════════════════════════════════════════════════════════════════════════════════════════
_ROLLBACK347 = _cut347(_INS347, '\n    warn "Health check FAILED', "\nfi\n\n# ═══")


def _rollback347(tag, wal=False, chown_rc=0, late=""):
    """The rollback over a panel the new version broke; (rc, output, log, the panel folder).

    `wal`: the snapshot holds a panel.db-wal of its own. `late`: shell run as the snapshot's data is unpacked,
    the way a service that is still up writes at that moment.
    """
    d = _dir347(tag)
    pd, backup, old = (os.path.join(d, n) for n in ("panel-dir", "backup", "old"))
    _put347(os.path.join(old, "app.py"), "OLD\n")
    _put347(os.path.join(old, "data", "panel.db"), "OLD DB\n")
    if wal:
        _put347(os.path.join(old, "data", "panel.db-wal"), "OLD WAL\n")
    _put347(os.path.join(pd, "app.py"), "NEW\n")
    _put347(os.path.join(pd, "data", "panel.db"), "NEW DB\n")
    _put347(os.path.join(pd, "data", "panel.db-wal"), "NEW WAL\n")
    os.makedirs(backup)
    # The update's own log: as it was when the snapshot was taken, and still being written by the run's parent.
    _put347(os.path.join(old, "data", "self-update.log"), "[1/6]\n")
    held = open(os.path.join(pd, "data", "self-update.log"), "w", encoding="utf-8")  # noqa: SIM115
    held.write("[1/6]\n[6/6]\n")
    held.flush()
    rc, out = _bash347(
        "set -euo pipefail\nPANEL_DIR=%s\nBACKUP=%s\nPANEL_USER=%s\nRUN_AS_ROOT=1\nHEALTH_CODE=500\nFROM_VER=1\n"
        "TO_VER=2\nTREE_SUDO=''\n" % (pd, backup, _ME347) + _SAY347
        + "tar -C %s --exclude=./data -czf %s/code.tgz .\ntar -C %s/data -czf %s/data.tgz .\n" % (old, backup, old, backup)
        + 'svc() { echo "SVC $1 $(cat "$PANEL_DIR/app.py" 2>/dev/null)" >> "$LOG"; }\n'
        'tar() { command tar "$@" || return; case "$*" in *-xzf*data.tgz*) %s;; esac; }\n' % (late or ":")
        + "install_deps() { :; }\nensure_tree_modes() { :; }\nrestore_service_unit() { :; }\n"
        "_chown_panel_tree() { return %d; }\nhealth_check() { HEALTH_CODE=302; echo HEALTH >> \"$LOG\"; }\n" % chown_rc
        + _ROLLBACK347 + "\n", d, {"LOG": os.path.join(d, "log")})
    held.write("=== installer exit 1 ===\n")
    held.close()
    return rc, out, (_text347(d, "log") or "").splitlines(), pd


_r347 = _rollback347("rb")
check("install.sh rollback: the service is stopped before the first file of the new version is removed, and "
      "started once the old one is back",
      _r347[2] == ["SVC stop NEW", "SVC daemon-reload OLD", "SVC restart OLD", "HEALTH"], repr(_r347))
check("install.sh rollback: ...and the old code and database are in place again (control)",
      _text347(_r347[3], "app.py") == "OLD" and _text347(_r347[3], "data", "panel.db") == "OLD DB"
      and "Rollback succeeded" in _r347[1], repr(_r347))
check("install.sh rollback: the update's own log is not put back to what it was at the snapshot, and still takes the "
      "line that says how the update ended",
      _text347(_r347[3], "data", "self-update.log") == "[1/6]\n[6/6]\n=== installer exit 1 ===", repr(_ls347(_r347[3], "data")))
_r347 = _rollback347("rb-late", late='echo LATE > "$PANEL_DIR/data/panel.db-wal"; echo x > "$PANEL_DIR/data/panel.db-shm"')
check("install.sh rollback: a panel.db-wal or -shm that is not the snapshot's is not left beside the restored database",
      _text347(_r347[3], "data", "panel.db-wal") is None and _text347(_r347[3], "data", "panel.db-shm") is None
      and _text347(_r347[3], "data", "panel.db") == "OLD DB", repr((_r347, _ls347(_r347[3], "data"))))
_r347 = _rollback347("rb-wal", wal=True)
check("install.sh rollback: ...while the snapshot's own -wal, which holds its last writes, stays (control)",
      _text347(_r347[3], "data", "panel.db-wal") == "OLD WAL", repr(_r347))
_r347 = _rollback347("rb-chown", chown_rc=1)
check("install.sh rollback: a chown that fails is a warning, and the service is still started and checked",
      _r347[2][-2:] == ["SVC restart OLD", "HEALTH"] and "WARN Some of the panel's files" in _r347[1], repr(_r347))
_r347 = _rollback347("rb-term", late="kill -TERM $$; kill -HUP $$")
check("install.sh rollback: a stop or a dropped session half-way does not leave the panel down",
      _r347[2][-1:] == ["HEALTH"] and _text347(_r347[3], "app.py") == "OLD", repr(_r347))


# ════════════════════════════════════════════════════════════════════════════════════════════
# 3. uninstall.sh: the websites the panel hosts on this machine
# ════════════════════════════════════════════════════════════════════════════════════════════
_UNI347 = _read347("panel", "install", "uninstall.sh")
_WEB_UNIT347 = "etc/systemd/system/lgsm-web-proxy.service"


def _webroot347(tag, *files):
    root = os.path.join(_dir347(tag), "root")
    os.makedirs(root)
    for f in files:
        _put347(os.path.join(root, f), "")
    return root


def _ask_uninstall347(root):
    """The whole uninstaller, as a per-user one, up to its confirmation (there is no terminal to answer it)."""
    home = os.path.join(os.path.dirname(root), "home")
    _put347(os.path.join(home, "linuxgsm-panel", "app.py"), "")
    rc, out = _bash347('id() { case "$*" in -u) echo 4242;; -un) echo p347;; ws12) return 0;; *) return 1;; esac; }\n'
                       'systemctl() { echo "SYSTEMCTL $*"; }\nsudo() { echo "SUDO $*"; }\nexport -f id systemctl sudo\n'
                       "bash %s\n" % os.path.join(_root, "panel", "install", "uninstall.sh"), home,
                       {"HOME": home, "PANEL_UNINSTALL_WEB_ROOT": root})
    return rc, out, os.path.exists(os.path.join(home, "linuxgsm-panel", "app.py"))


_u347 = _ask_uninstall347(_webroot347("w-sites", _WEB_UNIT347, "var/lib/linuxgsm-panel-websites/ws12",
                                      "var/lib/linuxgsm-panel-websites/ws7", "var/lib/linuxgsm-panel-websites/lgsmtunnel"))
_ask347 = _u347[1].find("Refusing to uninstall without confirmation")
check("uninstall.sh: on a host with websites it says, before it asks, that they stop working, and names their accounts",
      0 <= _u347[1].find("WEBSITES the panel set up (accounts: ws12)") < _u347[1].find("STOP WORKING") < _ask347
      and _u347[0] == 1 and _u347[2], repr(_u347))
_u347 = _ask_uninstall347(_webroot347("w-none"))
check("uninstall.sh: ...and says nothing of websites on a host without any (control)",
      "Refusing to uninstall without confirmation" in _u347[1] and "WEBSITE" not in _u347[1], repr(_u347))


def _web_left347(root, sites=""):
    """What the end of the uninstall says is left of the websites."""
    return _bash347(_SAY347 + "WEB_ROOT=%s\n_WEB_SITES='%s'\n" % (root, sites) + _fn347(_UNI347, "_web_parts")
                    + _cut347(_UNI347, "\n_note_websites_left() {", '\necho ""\nok "LinuxGSM Panel has been uninstalled."'),
                    root)[1]


_wr347 = _webroot347("w-left", _WEB_UNIT347, "etc/systemd/system/lgsm-web-proxy-rebind.timer",
                     "etc/fail2ban/jail.d/lgsm-web.conf", "etc/lgsm-web-proxy/Caddyfile")
_wl347 = _web_left347(_wr347, "ws7 ws12")
check("uninstall.sh: the end names each website account and each piece of the web server it leaves on the host",
      all(x in _wl347 for x in ("account ws7", "account ws12", "/etc/lgsm-web-proxy\n", "lgsm-web-proxy.service",
                                "lgsm-web-proxy-rebind.timer", "jail.d/lgsm-web.conf"))
      and "egress-guard" not in _wl347 and os.path.exists(os.path.join(_wr347, "etc/lgsm-web-proxy/Caddyfile")),
      repr(_wl347))
check("uninstall.sh: ...and nothing where no website was ever hosted (control)",
      _web_left347(_webroot347("w-left-none")) == "", "")
_HELPER347 = _read347("tools", "panel-helper")
_WEB_PATHS347 = [ln.split(" = ", 1)[1].strip('"') for ln in _HELPER347.splitlines()
                 if ln.startswith(("WEB_MARK_DIR = ", "WEB_PROXY_DIR = ", "WEB_PROXY_ETC = ", "WEB_PROXY_STATE = ",
                                   "WEB_JOURNAL_CONF = ", "WEB_GUARD_JAIL_FILE = ", "WEB_GUARD_ACTION_FILE = ",
                                   "WEB_LOG_DIR = "))]
_WEB_UNITS347 = [ln.split(" = ", 1)[1].strip('"') for ln in _HELPER347.splitlines()
                 if ln.startswith(("WEB_PROXY_UNIT = ", "WEB_GUARD_UNIT = ", "WEB_REBIND_UNIT = ", "WEB_REBIND_TIMER = "))]
_MISSING347 = [p for p in _WEB_PATHS347 + _WEB_UNITS347
               for doc in (_fn347(_UNI347, "_web_parts"), _read347("docs", "install.md")) if p not in doc]
check("uninstall.sh and docs/install.md name every folder, file and unit the helper makes for the websites",
      len(_WEB_PATHS347) == 8 and len(_WEB_UNITS347) == 4 and not _MISSING347, repr((_WEB_PATHS347, _MISSING347)))


# ════════════════════════════════════════════════════════════════════════════════════════════
# 4. panel-helper: the installer at the 30-minute limit
# ════════════════════════════════════════════════════════════════════════════════════════════
class _SlowInstaller347(_sp347.Popen):
    """The helper's own child, whose 30 minutes are up as soon as it has started; the grace is real but short."""

    waited = []

    def wait(self, timeout=None):
        type(self).waited.append(timeout)
        if timeout != 1800:
            return super().wait(timeout and min(timeout, 20))
        for _ in range(400):                    # until the script has set its traps
            if os.path.exists(os.path.join(self.args[1] + ".ready")):
                break
            _time347.sleep(0.05)
        # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-tainted-env-args.dangerous-subprocess-use-tainted-env-args -- an exception
        raise _sp347.TimeoutExpired(self.args, timeout)


def _limit347(tag, body, slow=True):
    """_run_installer_to over a stand-in installer; (its answer, what the installer wrote down)."""
    path = os.path.join(_dir347(tag), "install.sh")
    _put347(path, body, 0o700)
    saved = _helper347.subprocess, _helper347.resolve, _helper347.INSTALLER_PATH
    _SlowInstaller347.waited = []
    try:
        _helper347.subprocess = _NS347(Popen=_SlowInstaller347 if slow else _sp347.Popen, STDOUT=_sp347.STDOUT,
                                       TimeoutExpired=_sp347.TimeoutExpired, DEVNULL=_sp347.DEVNULL)
        _helper347.resolve, _helper347.INSTALLER_PATH = (lambda prog: "/bin/bash"), path
        with open(path + ".out", "w", encoding="utf-8") as log:
            got = _helper347._run_installer_to(log, "/", dict(os.environ))
    finally:
        _helper347.subprocess, _helper347.resolve, _helper347.INSTALLER_PATH = saved
    return got, _text347(path + ".log")


_l347 = _limit347("l-term", 'trap \'kill "$kid" 2>/dev/null; sleep 0.3; echo recovered >> "$0.log"; exit 143\' TERM\n'
                  'sleep 60 & kid=$!\n: > "$0.ready"\nwait\n')
check("helper self-update: an installer past its 30 minutes is asked to stop and gets to finish its own recovery",
      _l347 == ("124 (the installer was stopped after 30 minutes)", "recovered"), repr(_l347))
check("helper self-update: ...with minutes to do it in, before it is killed",
      len(_SlowInstaller347.waited) == 2 and _SlowInstaller347.waited[1] >= 120, repr(_SlowInstaller347.waited))
_l347 = _limit347("l-ok", 'echo ran >> "$0.log"; exit 3\n', slow=False)
check("helper self-update: ...while one that ends in time is reported by its own exit status (control)",
      _l347 == ("3", "ran"), repr(_l347))


# ════════════════════════════════════════════════════════════════════════════════════════════
# 5. install.sh: one run at a time
# ════════════════════════════════════════════════════════════════════════════════════════════
# From the lock to the fresh-or-update decision, as install.sh runs them.
_GATE347 = _cut347(_INS347, "\n# ── One installer at a time ──",
                   "\n# ═════════════════════════════════════════════════════════\n# UPDATE PATH")


def _gate347(d, after="", before=""):
    """A script holding install.sh's lock and its decision over the panel folder in `d`, then `after`."""
    path = os.path.join(d, "gate-%d.sh" % len(os.listdir(d)))
    _put347(path, "set -euo pipefail\nPANEL_DIR=%s/panel\nUNIT_FILE=%s/unit\nPANEL_USER=%s\nRUN_AS_ROOT=1\n"
            % (d, d, _ME347) + _ASROOT347 + _PLACE347 + _fn347(_INS347, "_panel_started_run") + before
            + _GATE347.replace("/run/linuxgsm-panel-install.lock", d + "/lock") + "\necho WENT-ON\n" + after, 0o700)
    return path


_ld347 = _dir347("lock")
_first347 = _gate347(_ld347, 'echo > "%s/held"\nread -r _ || true\n' % _ld347)
_p347 = _sp347.Popen(["bash", _first347], stdin=_sp347.PIPE, stdout=_sp347.DEVNULL,  # nosec B603 B607 - own script
                     stderr=_sp347.STDOUT)
try:
    for _ in range(400):
        if os.path.exists(os.path.join(_ld347, "held")) or _p347.poll() is not None:
            break
        _time347.sleep(0.05)
    _k347 = _bash347("bash " + _gate347(_ld347), _ld347)
finally:
    _p347.stdin.close()
    _p347.wait(30)
check("install.sh: a second run while one is working stops at once, names it, and changes nothing",
      _k347[0] == 1 and "already running on this host (process %d)" % _p347.pid in _k347[1] and "WENT-ON" not in _k347[1],
      repr(_k347))
_k347 = _bash347("bash " + _gate347(_ld347), _ld347)
check("install.sh: ...and once that one has ended, the next run goes on (control)", _k347 == (0, "WENT-ON\n"), repr(_k347))
check("install.sh: the lock is its owner's alone to open, so no other account can hold it",
      _mode347(_ld347, "lock") == 0o600, repr(_mode347(_ld347, "lock")))
_k347 = _bash347("bash " + _gate347(_ld347, "bash %s\n" % _gate347(_ld347)), _ld347)
check("install.sh: a run started by the run that holds the lock goes on (the script calling itself)",
      _k347 == (0, "WENT-ON\nWENT-ON\n"), repr(_k347))
_leaves347 = _gate347(_ld347, "sleep 20 >/dev/null 2>&1 &\necho $! > %s/kid\n" % _ld347)
_k347 = _bash347("bash %s\nbash %s\n" % (_leaves347, _gate347(_ld347)), _ld347)
_kid347 = _text347(_ld347, "kid")
if _kid347:
    os.kill(int(_kid347), 15)
check("install.sh: ...and a run that ended does not hold up the next through something it left running",
      _k347 == (0, "WENT-ON\nWENT-ON\n"), repr(_k347))
_k347 = _bash347("bash " + _gate347(_ld347, before="flock() { return 127; }\ncommand() { [ \"$2\" != flock ] && "
                                                   "builtin command \"$@\"; }\n"), _ld347)
check("install.sh: a host with no flock is warned and installs as before",
      _k347[0] == 0 and "WARN Could not lock" in _k347[1] and _k347[1].endswith("WENT-ON\n"), repr(_k347))
_f347 = _fresh347("f-killed", setup='mkdir -p "$HELPER_DIR/.fresh.old/tree"\n')
check("install.sh: a staging folder an install that was killed left behind is removed by the next one",
      _f347[0] == 0 and _stages347(_f347[3]) == [], repr((_f347, _stages347(_f347[3]))))


# ════════════════════════════════════════════════════════════════════════════════════════════
# 6 and 7. The update check: commits that are no release of their own
# ════════════════════════════════════════════════════════════════════════════════════════════
def _card347(commits, maintenance=(), signed=None, states=None):
    """The update status of a checkout `commits` (newest first) behind; (status, the commits GitHub was asked about)."""
    asked = []

    def _git(args, timeout=45):
        if args[0] == "rev-list":
            n = len(commits) if "--count" in args else int(args[args.index("-n") + 1])
            return (str(n) if "--count" in args else "\n".join(commits[:n]), "", 0)
        return ("app.py\n" if args[0] == "diff" else commits[0][:7] if args[0] == "rev-parse" else "", "", 0)

    def _ci(sha):
        asked.append(sha)
        return (states or {}).get(sha, "passing")
    fakes = {"_git": _git, "_is_git_checkout": lambda: True, "panel_version": lambda: "2026.12.1",
             "_tracked_branch": lambda: "main", "_remote_ci_state": _ci, "version_for_commit": lambda c="HEAD": "2026.12.2",
             "_release_gate_for": lambda branch: (lambda sha: signed is None or sha in signed),
             "_saved_release_names": lambda: (set(), set(maintenance)), "_ci_note_walk": lambda *a: None}
    saved = {n: getattr(_so347, n) for n in fakes}
    try:
        for n, v in fakes.items():
            setattr(_so347, n, v)
        return _so347._compute_update_status(), asked
    finally:
        for n, v in saved.items():
            setattr(_so347, n, v)


_C347 = ["%040x" % n for n in range(1, 61)]
_c347 = _card347(_C347[:41], maintenance=_C347[:40])
check("update check: a release under forty maintenance commits is found and offered, with one question to GitHub",
      _c347[0].get("update_available") is True and _c347[0].get("target_sha") == _C347[40] and _c347[1] == [_C347[40]],
      repr(_c347))
_c347 = _card347(_C347, states=dict.fromkeys(_C347, "failing"))
check("update check: ...while the questions to GitHub in one check stay few (control)",
      _c347[0].get("update_available") is False and _c347[1] == _C347[:25], repr((_c347[0], len(_c347[1]))))
_c347 = _card347(_C347[:2], maintenance=_C347[:2], states=dict.fromkeys(_C347, "pending"))
check("update check: a checkout behind by maintenance commits alone is up to date, whatever their checks say, and "
      "GitHub is not asked about them",
      (_c347[0].get("update_available"), _c347[0].get("ci_state"), _c347[1]) == (False, "passing", []), repr(_c347))


def _press_update347(status):
    """What the Update button answers when the check it repeats finds `status`."""
    saved = _so347.panel_update_status, _so347._is_git_checkout
    try:
        _so347.panel_update_status, _so347._is_git_checkout = (lambda force=False: status), (lambda: True)
        return _so347.panel_self_update()
    finally:
        _so347.panel_update_status, _so347._is_git_checkout = saved


_pressed347 = _press_update347(_c347[0])
check("update check: ...and the Update button then says up to date, not that an update is being verified",
      _pressed347 == (False, _so347.PANEL_UP_TO_DATE), repr(_pressed347))
_c347 = _card347(_C347[:2], maintenance=_C347[:1], states={_C347[0]: "failing", _C347[1]: "pending"})
check("update check: a release still being checked under a maintenance commit is reported by its own checks",
      (_c347[0].get("update_available"), _c347[0].get("ci_state"), _c347[1]) == (False, "pending", [_C347[1]]),
      repr(_c347))
_c347 = _card347(_C347[:2], signed=())
check("update check: ...and with no signed commit at all nothing is offered or asked (control)",
      (_c347[0].get("update_available"), _c347[0].get("ci_state"), _c347[1]) == (False, "unsigned", []), repr(_c347))


# ════════════════════════════════════════════════════════════════════════════════════════════
# 8. The port `manage.py setup-token` prints
# ════════════════════════════════════════════════════════════════════════════════════════════
# The panel's own server in a child that, like the panel, is not dumpable: its /proc/<pid>/fd is not
# readable from here, so the port can only come from what it wrote down.
_SERVE347 = r"""
import os, sys
from pathlib import Path
os.environ["EVENTLET_NO_GREENDNS"] = "yes"
sys.path.insert(0, sys.argv[1])
from flask import Flask
from panel.core import config, wsgi_serve
config.DATA_DIR = Path(sys.argv[2])
config.RUNNING_PORT_FILE = config.DATA_DIR / "running_port"
config.keep_out_of_core_dumps()
app = Flask("p347")
wsgi_serve.serve(app, "127.0.0.1", 0, on_listen=config.record_running_port)
"""


def _answers347(port):
    """Whether anything on this machine accepts a connection on `port`."""
    try:
        _sock347.create_connection(("127.0.0.1", port or 1), timeout=5).close()
    except OSError:
        return False
    return True


def _running_port347():
    d = _dir347("port")
    path = _cfg347.Path(d) / "running_port"
    saved = _cfg347.RUNNING_PORT_FILE
    # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-audit.dangerous-subprocess-use-audit
    p = _sp347.Popen([_sys347.executable, "-c", _SERVE347, str(_root), d],  # nosec B603 - own script
                     stdout=_sp347.DEVNULL, stderr=_sp347.DEVNULL)
    try:
        _cfg347.RUNNING_PORT_FILE = path
        for _ in range(600):
            if path.exists() or p.poll() is not None:
                break
            _time347.sleep(0.05)
        port = _cfg347.running_port()
        answers = _answers347(port)
        mode = path.stat().st_mode & 0o777 if path.exists() else None
        p.kill()
        p.wait(30)
        gone = _cfg347.running_port()
        path.write_text("%d %s 5000\n" % (os.getpid(), "1"), encoding="ascii")
        reused = _cfg347.running_port()
    finally:
        _cfg347.RUNNING_PORT_FILE = saved
        if p.poll() is None:
            p.kill()
            p.wait(30)
    check("setup-token: the port the running panel listens on is known, though the panel's process cannot be looked into",
          port is not None and answers, repr((port, answers)))
    check("setup-token: ...the file is its owner's alone", mode == 0o600, repr(mode))
    check("setup-token: ...and once that panel is gone, or another process has its number, there is none (control)",
          (gone, reused) == (None, None), repr((gone, reused)))


_running_port347()
check("app.py: the panel's own start writes the port down",
      "wsgi_serve.serve(app, app.config[\"BOOT_BIND\"], port, ssl_args, on_listen=record_running_port)"
      in _read347("panel", "install", "app.py"), "")


# ════════════════════════════════════════════════════════════════════════════════════════════
# 9. uninstall.sh: a panel folder that is a link
# ════════════════════════════════════════════════════════════════════════════════════════════
_RMTREE347 = _cut347(_UNI347, "\n# ── Remove the panel files (with a guard", "\n# ── Root-owned pieces a PER-USER install creates too")


def _unlink347(tag, *files, keep=False):
    """The uninstaller's file removal, as root, over a link to a folder holding `files`; (output, link, folder)."""
    d = _dir347(tag)
    real, link = os.path.join(d, "disk", "panel"), os.path.join(d, "linuxgsm-panel")
    os.makedirs(real)
    for f in files:
        _put347(os.path.join(real, f), "x")
    os.symlink(real, link)
    out = _bash347("set -euo pipefail\nPANEL_DIR=%s\nPANEL_USER=lgsmpanel\n" % link + _SAY347
                   + "id() { echo 0; }\nsudo() { echo \"SUDO $2\"; shift 2; %s; }\n" % ("false" if keep else '"$@"')
                   + _RMTREE347, d)[1]
    return out, link, real


_n347 = _unlink347("un-link", "panel/install/app.py", "data/panel.db", "data/config.json", ".git/HEAD")
check("uninstall.sh: a panel folder that is a link has the folder it names removed too, by the panel's account",
      not os.path.lexists(_n347[1]) and not os.path.exists(_n347[2]) and "SUDO lgsmpanel" in _n347[0]
      and "still there" not in _n347[0], repr(_n347))
_n347 = _unlink347("un-keep", "panel/install/app.py", "data/panel.db", keep=True)
check("uninstall.sh: ...and where that account cannot remove it, it says where the database still is",
      not os.path.lexists(_n347[1]) and os.path.exists(os.path.join(_n347[2], "data", "panel.db"))
      and "still there" in _n347[0] and _n347[2] in _n347[0], repr(_n347))
_n347 = _unlink347("un-other", "notes.txt", "data/mine.txt")
check("uninstall.sh: ...while a link to a folder that is not a panel's loses only the link (control)",
      not os.path.lexists(_n347[1]) and os.path.exists(os.path.join(_n347[2], "notes.txt"))
      and "SUDO" not in _n347[0], repr(_n347))


# ════════════════════════════════════════════════════════════════════════════════════════════
# 10. install.sh: root on a host with a per-user panel
# ════════════════════════════════════════════════════════════════════════════════════════════
def _other347():
    d = _dir347("other")
    _put347(os.path.join(d, "ann", "linuxgsm-panel", "panel", "install", "app.py"), "")
    _put347(os.path.join(d, "ann", ".config", "systemd", "user", "linuxgsm-panel.service"), "")
    block = _cut347(_INS347, '\n_other_install=""\n', '\nif [[ "$(id -u)" -eq 0 ]]; then\n    RUN_AS_ROOT=1')
    return d, _bash347(_ASROOT347 + "SERVICE_USER=lgsmpanel\n" + _PLACE347 + block.replace("/home/*", d + "/*"), d)


_o347 = _other347()
_cmd347 = "sudo -u ann -i bash %s/ann/linuxgsm-panel/install.sh" % _o347[0]
check("install.sh: the command it gives for updating someone's own panel names that account and the full path, so "
      "root's shell does not turn it into /root's", _o347[1][0] == 1 and _cmd347 in _o347[1][1], repr(_o347))
