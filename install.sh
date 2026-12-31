#!/usr/bin/env bash
set -euo pipefail

# Every command below runs in C.UTF-8, and LANGUAGE is exported EMPTY. This script reads what
# its commands print by their English words (`ufw status` "Status: active", apt-cache's
# "Candidate:"), and on a German or Dutch host they print `Status: aktiv` / `Installationskandidat:`,
# so a fresh install read an active UFW as inactive, never opened the panel port and printed the
# setup link as reachable. Empty rather than unset: gettext honours LANGUAGE over LC_ALL for any
# locale but plain C, and sudo keeps an exported LANGUAGE (env_keep), where an unset one is filled
# in from /etc/default/locale by sudo's PAM stack. C.UTF-8, not C, keeps UTF-8 names intact. The
# panel's own reads do the same (ssh_manager/_core.py _R19A_C_LOCALE). Nothing here starts a game
# server, and the panel service takes its environment from its unit, not from this shell.
export LC_ALL=C.UTF-8 LANG=C.UTF-8 LANGUAGE=

# Absolute path to THIS script — install_root_tools copies it to the root-owned location, and
# "$0" inside a function is fragile to read. Captured once, before any cd.
SCRIPT_PATH="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"

# Never block on a git credential prompt (private/unreachable remote) — fail fast.
export GIT_TERMINAL_PROMPT=0
export GIT_ASKPASS=true

# `systemctl --user` needs XDG_RUNTIME_DIR to reach the user bus. It's set for
# interactive logins, but NOT for a plain non-interactive SSH command (e.g. an
# auto-deploy workflow running `ssh host 'bash install.sh'`). Default it so the
# --user service model works in that case too. (Root installs use the system bus.)
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"

# ─────────────────────────────────────────────────────────
# LinuxGSM Panel — all-in-one installer / updater
#
#   Install with ONE command:
#     curl -fsSL https://raw.githubusercontent.com/FMSMITH91/linuxgsm-panel/main/install.sh | bash
#
#   …or from a checkout:
#     git clone https://github.com/FMSMITH91/linuxgsm-panel.git
#     cd linuxgsm-panel && bash install.sh
#
#   Update with the installer already on the host, which moves only to a signed release:
#     cd / && sudo bash /usr/local/lib/linuxgsm-panel/install.sh     (root install)
#     bash ~/linuxgsm-panel/install.sh                                (per-user install)
#   (or the panel's Update button). Not the curl command again: that runs GitHub's installer, which
#   no release signature covers.
#
# Running the installer on an existing install performs a SAFE UPDATE:
#   • snapshots the current code + database first,
#   • pulls the new version, reinstalls deps, restarts the service,
#   • health-checks that the panel actually comes back up, and
#   • AUTO-ROLLS-BACK to the previous version (code + database) if it doesn't.
#   So a broken release can't leave you with a dead panel.
#
# Fresh install behaviour:
#   • Run as a NORMAL user → installs under that user as a systemd --user
#     service (with linger so it survives logout/reboot).
#   • Run as ROOT → does NOT run the panel as root. Creates a dedicated
#     non-login service user, installs under it, and runs it as a systemd
#     SYSTEM service (User=<that user>). The panel needs passwordless sudo to
#     manage the local host (create game-server users, apt, ufw…), so a NOPASSWD
#     sudoers entry is added for it.
#
#     WHAT THAT GRANT IS, precisely. On a fresh root install where all three
#     root-owned pieces below land, it is now:
#
#         <user> ALL=(root) NOPASSWD: /usr/local/lib/linuxgsm-panel/panel-helper
#
#     One command. The helper accepts a fixed verb table, validates every argument,
#     builds argv itself, and can reach no shell — resolve("bash") raises by design.
#
#     For years this said `ALL=(ALL) NOPASSWD:ALL`, and it was honest about it: there
#     was no privilege boundary between "the web panel is compromised" and "the host
#     is root-owned". Narrowing needed every privileged call site routed through the
#     helper first, because a sudoers rule permitting /bin/bash — or systemd-run, or
#     the tailscale binary, each of which runs whatever you hand it — is exactly
#     equivalent to NOPASSWD:ALL. A "scoped" list containing any of them would read
#     as narrower while granting identical power. None of them is in the narrow grant.
#
#     It also needed root to stop executing code out of the panel's own checkout.
#     PANEL_DIR is chown'd to the service user and rewritten by `git pull` on every
#     self-update, so a boundary that let root run files from it would have been
#     decorative. db_maintenance.py and this installer are therefore installed
#     root-owned beside the helper, and placed ONLY here — never by a verb.
#
#     THE GRANT STAYS WIDE if any of those pieces is missing, which is what happens
#     when this script has not been re-run as root since the update: the panel falls
#     back to `sudo bash -c '<verb rendered as text>'`, and narrowing under that
#     would break every privileged action rather than secure anything. Re-run this
#     installer as root to get the narrow grant. It prints which one it wrote.
#
#     If you only manage REMOTE servers from this panel, run this installer once as
#     root with PANEL_LOCAL_GRANT=0 — the panel keeps working and the grant goes away
#     entirely. The choice is recorded root-owned (panel.conf's local_grant), so later
#     updates keep it; PANEL_LOCAL_GRANT=1 puts the grant back. (Deleting the file by
#     hand is read the same way: the next update records it and leaves it deleted.)
# ─────────────────────────────────────────────────────────

REPO_URL="https://github.com/FMSMITH91/linuxgsm-panel.git"
# Branch to track. The panel can switch branches from the UI by exporting PANEL_BRANCH
# before invoking this script; unset (the normal path) keeps the default "main" unchanged. A by-hand
# update that names none, on a panel switched to another branch, stops first (_r39d_tracked_branch).
# Restricted to a safe git-ref charset so it can't inject options/paths into git commands.
#
# That choice moves the panel's CODE. It does not, by itself, choose where root takes its OWN pieces
# from (the helper, db_maintenance, this installer, the recovery command, gamedig's lockfile and
# install script): when the panel started the run, root takes those only from TRUSTED_BRANCH,
# whatever PANEL_BRANCH says. See root_source_commit.
TRUSTED_BRANCH="main"
DEFAULT_BRANCH="${TRUSTED_BRANCH}"
if [[ -n "${PANEL_BRANCH:-}" ]] && printf '%s' "${PANEL_BRANCH}" | grep -Eq '^[A-Za-z0-9._/-]{1,100}$' \
   && [[ "${PANEL_BRANCH#-}" = "${PANEL_BRANCH}" ]] && [[ "${PANEL_BRANCH##*..*}" = "${PANEL_BRANCH}" ]]; then
    DEFAULT_BRANCH="${PANEL_BRANCH}"
fi
SERVICE_USER="lgsmpanel"          # dedicated user created for root installs
# The group the panel's SECOND sudoers line names in its Runas position. Membership of it means
# "the panel may become this account" — never root, which stays reachable only through the helper.
# Must match privileged.GAME_GROUP and tools/panel-helper's GAME_GROUP.
GAME_GROUP="lgsmpanel-games"
KEEP_BACKUPS=3                    # how many previous-version snapshots to retain

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; NC='\033[0m'
# Never a reason to stop: on a terminal that has gone (a dropped SSH session) the write fails, and under
# `set -e` that ended the run at its next message, between a failed health check and its rollback too.
info()  { echo -e "${CYAN}$*${NC}" || true; }
ok()    { echo -e "${GREEN}✓${NC} $*" || true; }
warn()  { echo -e "${YELLOW}[!]${NC} $*" || true; }
# A `die` is a DELIBERATE, explained exit — it has already said what went wrong and what state the
# panel is left in. The update path arms an EXIT trap over the window where the panel is stopped
# (see [1/6]) to catch the UNexplained aborts: `set -e` on a failed pip, a full disk mid-fetch.
# Letting that trap ALSO print its generic [ERROR] on top of the accurate one would just bury it,
# so record that the operator has already been told and let the handler skip that one sentence.
#
# What this must NOT do is `trap - ERR EXIT`. That was tried, and it disarmed the handler for every
# die in the file — including the three reached through a FUNCTION CALL inside the stopped window
# (fetch_code's missing git, and the `visudo -cf` check in write_sudoers_grant and
# write_terminal_sudo_grant), each of which then exited with the panel still stopped: the exact
# outcome the trap was added to prevent, and a bug the next `die` added in there would inherit.
# The recovery is the handler's job for ALL exits; only the wording is conditional.
# Set here, never inherited: the abort handler compares it with [[ -eq ]], which evaluates its
# operand as arithmetic, so a value from the environment would be run as an expression by root.
_DIE_SAID=0
die()   { _DIE_SAID=1; echo -e "${RED}[ERROR]${NC} $*" >&2; exit 1; }

# The box only on a terminal. Anywhere else (the panel's update log, a deploy log) it is one plain
# line: drawn with box characters 45 columns wide, the box wrapped into broken lines on a phone.
if [[ -t 1 ]]; then
    echo -e "${CYAN}╔═══════════════════════════════════════════╗"
    echo    "║     LinuxGSM Panel — install / update     ║"
    echo -e "╚═══════════════════════════════════════════╝${NC}"
else
    echo "LinuxGSM Panel — install / update"
fi

# ── Prerequisites ──
command -v python3 >/dev/null 2>&1 || die "Python 3 is required."
PY_MM="$(python3 -I -c 'import sys;print("%d.%d"%sys.version_info[:2])' 2>/dev/null || true)"
[[ -n "${PY_MM}" ]] || die "python3 is installed but does not run.  sudo apt install --reinstall -y python3"
# requirements.txt is pinned for 3.10 and newer (tests/unit ties this floor to it). An older
# python3 only fails later, inside pip, as "No matching distribution found for …".
python3 -I -c 'import sys; sys.exit(sys.version_info < (3, 10))' 2>/dev/null \
    || die "Python 3.10 or newer is required, and this python3 is ${PY_MM}. Ubuntu 22.04 and later ship it."

# `python3 -m venv --help` succeeds even when the python3-venv / ensurepip package
# is missing (common on minimal Ubuntu/Debian VPS images), so the ONLY reliable
# test is to actually build a throwaway venv.
_venv_works() {
    local t; t="$(mktemp -d)" || return 1
    # Isolated, and from /: `-m` puts the current directory first on sys.path, and a self-update
    # runs install.sh from the panel's own checkout, where a planted venv.py would run as root. -I
    # keeps that directory off the path; running from / as well means nothing started here gets
    # the checkout as its working directory.
    if (cd / && python3 -I -m venv "${t}") >/dev/null 2>&1; then rm -rf "${t}"; return 0; fi
    rm -rf "${t}"; return 1
}

# If anything's missing, install it automatically on Debian/Ubuntu (this runs as
# root for a root install, and via sudo otherwise). On every run, so an update backfills what an
# older install never got. Besides what this script needs (a venv, git, curl), the panel runs these
# on its own host, and Ubuntu's minimal and cloud images leave them out (ubuntu-minimal has none of
# the three; ubuntu-standard brings cron and wget, and only recommends ufw):
#   wget  — every game install fetches linuxgsm.sh with it, BEFORE the game's own dependency step
#   cron  — crontab: autostart/monitor, scheduled restarts and updates, the weekly gamedig repair
#   ufw   — the Firewall page, auto-blocking, and the ports a game install opens. Installing the
#           package does not turn the firewall on; the panel never enables it unasked.
# apt-get with its non-interactive settings, for EVERY apt-get this script runs (a unit gate holds
# it): `_r30a_apt_ni <sudo prefix, "" as root> <apt-get arguments…>`. Through sudo they go ON ITS
# COMMAND LINE, by `env`: an `export` reaches apt-get on a root install only, since sudo's
# env_reset strips DEBIAN_FRONTEND and NEEDRESTART_MODE (Ubuntu's sudoers keeps neither; sudo-rs
# the same), so a per-user install run from a terminal stopped at a debconf, ucf or needrestart
# dialog in the upgrade it calls fully non-interactive. Not only the upgrade: needrestart's apt hook
# runs after every install (Node.js, npm, fail2ban, …), those send their output to /dev/null, and
# its dialog waited on a screen nobody could see — on the update path as root too, where they run
# before any `export` in this script. As root the settings are exported to apt-get alone, in a
# subshell, so the apt-get run is the one this shell resolves.
APT_NI_ENV=(DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a)
_r30a_apt_ni() {
    local s="$1"
    shift
    if [[ -n "${s}" ]]; then
        "${s}" env "${APT_NI_ENV[@]}" apt-get "$@"
    else
        ( export "${APT_NI_ENV[@]}"; apt-get "$@" )
    fi
}

# The apt options that keep, for ONE full-upgrade, every package this host's apt pinning would
# DOWNGRADE (a Pin-Priority over 1000 preferring an older version, often left by a third-party
# repo's setup): under -y apt refuses the WHOLE run otherwise ("Packages were downgraded and -y was
# used without --allow-downgrades"), so not one security update installed and this script said
# only "Some packages could not be upgraded" (review 1022a). The OS update job does the same
# (tools/panel-helper _r33_keep_installed_opts, privileged.py's remote form): a preferences file of
# its own, the keeps first and the host's /etc/apt/preferences after them, preferences.d still read. Sets
# _R34A_KEEP_OPTS (empty when nothing would be downgraded, or the check could not run: apt then
# runs as before) and _R34A_KEEP_DIR, for the caller to remove. Never fails, and never stops the
# upgrade: no temp dir, no dpkg, or a simulation that failed or ran past its time is said on screen
# and the upgrade goes ahead without the keep (a failed simulation read as "nothing to keep", with
# nothing said, and a hung one held the install with it).
_R34A_KEEP_OPTS=()
_R34A_KEEP_DIR=""
_r34a_keep_installed() {
    local pf p o n kept="" why=""
    _R34A_KEEP_OPTS=()
    _R34A_KEEP_DIR="$(mktemp -d 2>/dev/null)" || _R34A_KEEP_DIR=""
    # The C locale for a plan read by its words; a simulation needs no root.
    if [[ -z "${_R34A_KEEP_DIR}" ]] || [[ ! -d "${_R34A_KEEP_DIR}" ]]; then
        _R34A_KEEP_DIR=""
        why="no temp dir"
    elif ! command -v dpkg >/dev/null 2>&1; then
        why="no dpkg"
    elif ! env -u LANGUAGE LC_ALL=C.UTF-8 timeout 600 apt-get -s -o Debug::NoLocking=1 full-upgrade \
            > "${_R34A_KEEP_DIR}/plan" 2>/dev/null; then
        why="the simulation failed or timed out"
    fi
    if [[ -n "${why}" ]]; then
        warn "Could not check for packages apt would downgrade (${why}); running the upgrade as before."
        return 0
    fi
    pf="${_R34A_KEEP_DIR}/preferences"
    # Every write to the file is tested: under set -e a failed one (a full or unwritable temp dir)
    # aborted the whole install. One that fails means no keep pins and the upgrade as before, and a
    # file missing the host's own records is never used.
    if ! : 2>/dev/null > "${pf}"; then
        why="its preferences file could not be written"
    fi
    while [[ -z "${why}" ]] && read -r p o n; do
        if dpkg --compare-versions "${n}" lt "${o}" 2>/dev/null; then
            if ! printf 'Package: %s\nPin: version %s\nPin-Priority: 32000\n\n' "${p}" "${o}" \
                    2>/dev/null >> "${pf}"; then
                why="its preferences file could not be written"
            fi
            kept+=" ${p} ${o},"
        fi
    done < <(sed -n 's/^Inst \([^ ]*\) \[\([^] ]*\)\] (\([^ ]*\) .*/\1 \2 \3/p' "${_R34A_KEEP_DIR}/plan" || true)
    # The host's own records AFTER the keeps: apt takes a version's FIRST matching record, and an
    # operator's record that also matched the installed version would otherwise undo the keep.
    if [[ -z "${why}" ]] && [[ -f /etc/apt/preferences ]] && ! cat /etc/apt/preferences 2>/dev/null >> "${pf}"; then
        why="its preferences file could not be written"
    fi
    if [[ -n "${why}" ]]; then
        warn "Could not check for packages apt would downgrade (${why}); running the upgrade as before."
        return 0
    fi
    if [[ -n "${kept}" ]]; then
        _R34A_KEEP_OPTS=(-o "Dir::Etc::Preferences=${pf}")
        warn "Kept at the installed version (this host's apt pinning would DOWNGRADE them, which the"
        warn "  installer never does by itself; run apt by hand if you want that):${kept%,}"
    fi
    return 0
}

# The prerequisites' apt-get. This step is the one whose sudo has only ever needed to allow apt-get
# itself, and a sudo that allows apt-get and nothing else refuses `env`: then plain apt-get, whose
# output is on screen here, so a dialog can at least be seen and answered.
_r30a_prereq_apt() {
    _r30a_apt_ni "${SUDO}" "$@" && return 0
    [[ -n "${SUDO}" ]] || return 1
    ${SUDO} apt-get "$@"
}

if ! _venv_works || ! command -v git >/dev/null 2>&1 || ! command -v curl >/dev/null 2>&1 \
        || ! command -v wget >/dev/null 2>&1 || ! command -v crontab >/dev/null 2>&1 \
        || ! command -v ufw >/dev/null 2>&1 || ! command -v ssh-keygen >/dev/null 2>&1; then
    if command -v apt-get >/dev/null 2>&1; then
        SUDO=""; [[ "$(id -u)" -ne 0 ]] && SUDO="sudo"
        info "Installing prerequisites (python3-venv, python3-pip, git, curl, wget, cron, ufw, openssh-client)…"
        _r30a_prereq_apt update -qq || true
        _r30a_prereq_apt install -y python3-venv python3-pip git curl wget cron ufw openssh-client \
            || warn "apt-get reported an error — re-checking prerequisites anyway."
    fi
fi

# The time zone database. Only minimal images (Docker, some LXC) lack it — on 24.04 and later
# python3 itself depends on it — and without it zoneinfo rejects every time zone name the panel
# is given. A step of its own, and best-effort: noninteractive, because tzdata otherwise stops the
# install to ask for a region (it defaults to UTC); --no-upgrade, so an update never upgrades
# anything else on the way; and apt-get alone stays the only thing the prerequisites above need
# sudo to allow.
TZ_DB="/usr/share/zoneinfo/UTC"
if [[ ! -e "${TZ_DB}" ]] && command -v apt-get >/dev/null 2>&1; then
    SUDO=""; [[ "$(id -u)" -ne 0 ]] && SUDO="sudo"
    info "Installing tzdata (the time zone database)…"
    _r30a_apt_ni "${SUDO}" update -qq || true
    ${SUDO} env DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1 \
        apt-get install -y --no-upgrade tzdata || true
fi

# Hard-fail only on what we truly cannot proceed without.
_venv_works || die "Python can't create virtual environments. Install the venv package and re-run:
     sudo apt install -y python3-venv python3-pip"
command -v git >/dev/null 2>&1 || die "git is required.  sudo apt install -y git"
command -v curl >/dev/null 2>&1 || warn "curl not found — the health check will fall back to python3."
[[ -e "${TZ_DB}" ]] || warn "No time zone database, so time zone names will be rejected.  sudo apt install -y tzdata"
ok "Python ${PY_MM} found"

# Where is the source? Prefer the current checkout; otherwise we'll clone.
#
# NEVER on a self-update the panel started. The helper ran this installer from inside the panel's
# own checkout, so "the directory I was started in" was a directory the panel user owns and can
# swap for a link to any other tree of its own: that tree then read as the operator's clone, and
# root tar-copied it into PANEL_DIR, extracting through whatever directory links the panel had
# left there. Where root takes its OWN pieces from was already guarded (_operator_src requires
# the running installer to be that tree's install.sh); the copy of the code was not. The helper
# now starts the installer from "/", and a self-update means "update the checkout in place" in
# any case, so the working directory is simply not consulted when PANEL_SELF_UPDATE is set.
#
# And only the tree THIS installer came from: the working directory is the source when the running
# script is its install.sh, as _operator_src asks of root's own pieces. On file presence alone, the
# README's `curl … | bash` one-liner ($0 is then "bash") took ANY directory holding an app.py and a
# requirements.txt for the panel — an old clone it was run from was copied over the install with
# its .git, a downgrade the update path waves through for a local source, and a fresh install from
# some other Flask project installed that project as the panel.
# ── Where a panel file sits ──────────────────────────────────────────────────────────────────
# The root clean-up moves the files below out of the repository root into panel/install/, in two
# releases. This one teaches every reader the new place (panel/install/<name> first, the root
# second) and moves nothing, so a host that has run it can take the release that moves them. A host
# that skips straight to that one fails its update at the dependency step and rolls back: its
# installer reads requirements.txt at the root (shown on the test VPS, 2026-11-10).
# The files: app.py manage.py db_maintenance.py VERSION release-signers requirements.txt
# requirements-bootstrap.txt recover.sh uninstall.sh. install.sh itself stays at the root: it is
# the address the documented one-line install fetches.
MOVED_DIR="panel/install"
_tree_file() {   # _tree_file <dir> <name>: <dir>/panel/install/<name> when it is there, else <dir>/<name>
    if [[ -f "$1/${MOVED_DIR}/$2" ]]; then printf '%s\n' "$1/${MOVED_DIR}/$2"; else printf '%s\n' "$1/$2"; fi
}
panel_file() { _tree_file "${PANEL_DIR}" "$1"; }

SRC=""
if [[ -n "${PANEL_SELF_UPDATE:-}" ]]; then
    :   # the panel chose this run: fetch_code updates PANEL_DIR itself (see above)
elif [[ -f "$(_tree_file . app.py)" ]] && [[ -f "$(_tree_file . requirements.txt)" ]]; then
    if [[ "$(readlink -f -- "${SCRIPT_PATH}" 2>/dev/null)" = "$(pwd -P)/install.sh" ]]; then
        SRC="$(pwd)"
        ok "Using the current checkout as source: ${SRC}"
    else
        warn "Not using $(pwd) as the source: this installer was not started from it (run its own install.sh to install from it)."
    fi
fi

# ─────────────────────────────────────────────────────────
# Decide the install user + directory + service model.
# ─────────────────────────────────────────────────────────
# BEFORE choosing a mode, look for an install belonging to the OTHER one.
#
# The update check further down asks "is there an app.py and a unit file where I am about to
# install?" — but where that is has already been decided by how this script was invoked. Run as
# root it looks under the service user's home; run as yourself it looks under yours. Neither sees
# the other, so `sudo ./install.sh` on a host with a working per-user install found nothing,
# declared a fresh install, created the service user and built a SECOND panel beside the first:
# two services, two databases, both wanting the same port.
#
# Refuse instead, and say exactly what was found. Adopting the other install automatically would
# mean moving a running service between systemd scopes (--user to system or back) and re-owning
# its data directory, which is a bigger and more dangerous operation than this script should
# perform without being asked.
_other_install=""
if [[ "$(id -u)" -eq 0 ]]; then
    # Running as root: is there a per-user install under some human's home?
    for _h in /home/*; do
        [[ -f "$(_tree_file "${_h}/linuxgsm-panel" app.py)" ]] || continue
        _u="$(basename "${_h}")"
        [[ "${_u}" = "${SERVICE_USER}" ]] && continue      # that IS the root-install location
        [[ -f "${_h}/.config/systemd/user/linuxgsm-panel.service" ]] || continue
        _other_install="${_h}/linuxgsm-panel (per-user service, owned by '${_u}')"
        break
    done
elif [[ -f "/etc/systemd/system/linuxgsm-panel.service" ]]; then
    # Running as a normal user: is there already a system-service install?
    _other_install="a system service (/etc/systemd/system/linuxgsm-panel.service)"
fi
if [[ -n "${_other_install}" ]]; then
    warn "This host already has a LinuxGSM Panel installed in the OTHER service model:"
    warn "    ${_other_install}"
    warn "Installing the way you just invoked this script would create a SECOND, separate panel —"
    warn "its own user, service, database and port — rather than updating the one you have."
    if [[ "$(id -u)" -eq 0 ]]; then
        warn "To update the existing install, run it AS THAT USER, without sudo:"
        warn "    sudo -u ${_u} -i bash ${_h}/linuxgsm-panel/install.sh"
    else
        warn "To update the existing install, run this script as root:"
        warn "    sudo bash install.sh"
    fi
    die "Refusing to build a parallel install."
fi

if [[ "$(id -u)" -eq 0 ]]; then
    RUN_AS_ROOT=1
    PANEL_USER="${SERVICE_USER}"
    if ! id "${PANEL_USER}" >/dev/null 2>&1; then
        warn "Running as root — the panel will be installed as a dedicated non-root user '${PANEL_USER}' (not as root)."
        useradd --system --create-home --shell /bin/bash "${PANEL_USER}"
        ok "Created service user '${PANEL_USER}'"
    fi
    PANEL_HOME="$(getent passwd "${PANEL_USER}" | cut -d: -f6)"
    PANEL_DIR="${PANEL_HOME}/linuxgsm-panel"
    UNIT_FILE="/etc/systemd/system/linuxgsm-panel.service"
else
    RUN_AS_ROOT=0
    PANEL_USER="$(id -un)"
    PANEL_DIR="${HOME}/linuxgsm-panel"
    UNIT_FILE="${HOME}/.config/systemd/user/linuxgsm-panel.service"
fi

# systemctl / journalctl wrappers that target the right scope (system vs --user).
svc() { if [[ "${RUN_AS_ROOT}" -eq 1 ]]; then systemctl "$@"; else systemctl --user "$@"; fi; }

svc_active() { svc is-active linuxgsm-panel.service 2>/dev/null || true; }

# The panel's version is the date of the commit it runs, in UTC, as YYYY.M.D with no leading zeros
# (2026.9.26), followed by the short commit, as the footer shows it ("2026.9.26 · a1b2c3d"): every
# commit of a day shares the date. The same rule as panel_version() in panel/ops/system_ops.py.
#
# The zeros are taken off by printf rather than date's %-m and %-d, which are GNU extensions, and
# the digits are read base-10 (10#) so "08" and "09" are not taken for bad octal. Anything that is
# not 1-12 ASCII digits is refused, as the panel refuses it.
_epoch_version() {
    local ymd
    case "${1:-}" in ''|*[!0-9]*) return 1 ;; esac
    [[ "${#1}" -le 12 ]] || return 1
    ymd="$(date -u -d "@$1" +%Y.%m.%d 2>/dev/null)" || return 1
    [[ "${ymd}" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)$ ]] || return 1
    printf '%d.%d.%d\n' "$((10#${BASH_REMATCH[1]}))" "$((10#${BASH_REMATCH[2]}))" \
        "$((10#${BASH_REMATCH[3]}))"
}

# Without a .git (a GitHub "Download ZIP" or `git archive` copy) the date comes from VERSION, where
# export-subst left the commit's epoch. The bare placeholder reads as unknown; anything else is a
# hand-kept version from before dates (an older snapshot), shown as it is.
#
# Read through _owner_read (it says why: as root this used to print any file a VERSION symlink
# named, into a log the panel reads), and only its first 64 printable characters are shown. The
# file is the panel user's, and "shown as it is" put its bytes on root's terminal: escape
# sequences included, which setup_link_token already refuses to do for the same reason.
_version_file() {
    local raw
    raw="$(_owner_read "$(panel_file VERSION)" | tr -d '[:space:]' | tr -cd '[:print:]')" || raw=""
    raw="${raw:0:64}"   # a substring, not `| head -c`, whose early exit is a SIGPIPE under pipefail
    case "${raw}" in
        ''|\$Format:*) echo "unknown" ;;
        *[!0-9]*) echo "${raw}" ;;
        *) _epoch_version "${raw}" || echo "unknown" ;;
    esac
}

# Whether a game server session is running on this host — what decides that a pending reboot is
# left to the operator rather than done here. `pgrep -x` matches the WHOLE process name, and tmux
# renames its server process to "tmux: server": the old `pgrep -x tmux` (the client's name) found
# nothing on a host running four LinuxGSM servers (measured on the test VPS), so this script
# rebooted a busy host. The panel's bootstrap asks the same question (hosts.GAME_SESSIONS_PROBE).
game_sessions_running() {
    pgrep -x 'tmux: server|tmux|SCREEN|screen' >/dev/null 2>&1
}

panel_version() {
    local ts="" sha="" ver=""
    if [[ -d "${PANEL_DIR}/.git" ]]; then
        ts="$(_gitc log -1 --no-show-signature --format=%ct HEAD -- 2>/dev/null)" || ts=""
        sha="$(_gitc rev-parse --short HEAD 2>/dev/null)" || sha=""
        case "${sha}" in *[!0-9a-f]*) sha="" ;; esac
        if ver="$(_epoch_version "${ts}")"; then
            echo "$(_release_name "${ver}")${sha:+ · ${sha}}"
            return 0
        fi
    fi
    _version_file
}

# HEAD's release name (2026.11.16.2) when its signing saved one, else the date version `$1`: the
# same rule as _release_name in panel/ops/system_ops.py. tools/sign-release.sh saves main/<sha>.name
# on release-signatures (fetched into RELEASE_SIG_REF); a commit that changes nothing a panel runs
# gets none, and main/<sha>.inherit instead, so the first named commit walking back HEAD's first
# parents of the same date, past such commits only, is the release running. Any other unnamed
# commit (its release not published) may run new code and prints the date. Only a name of that
# date (with or without a suffix) is printed. The listing is matched with `case`, not a here-string
# (bash writes one over 64 KiB to a temporary file, which a full /tmp loses silently).
_release_name() {
    local ver="$1" names day cand ct name
    local ref="${RELEASE_SIG_REF:-refs/linuxgsm-panel/release-signatures}:${DEFAULT_BRANCH:-main}"
    names="$(_gitc ls-tree --name-only "${ref}" 2>/dev/null)" || names=""
    [[ "${ver}" =~ ^([0-9]{4})\.([0-9]{1,2})\.([0-9]{1,2})$ && -n "${names}" ]] || { echo "${ver}"; return 0; }
    day="$(date -u -d "${BASH_REMATCH[1]}-${BASH_REMATCH[2]}-${BASH_REMATCH[3]}" +%s 2>/dev/null)" \
        || { echo "${ver}"; return 0; }
    names=$'\n'"${names}"$'\n'
    while IFS=' ' read -r cand ct; do
        [[ "$(_epoch_version "${ct}")" == "${ver}" && "${cand}" =~ ^[0-9a-f]{40}$ ]] || break
        case "${names}" in
            *$'\n'"${cand}.name"$'\n'*)
                name="$(_gitc cat-file blob "${ref}/${cand}.name" 2>/dev/null | tr -d '[:space:]')" || name=""
                [[ "${name}" =~ ^${ver//./\\.}(\.[0-9]{1,3})?$ ]] && { echo "${name}"; return 0; }
                break ;;
            *$'\n'"${cand}.inherit"$'\n'*) ;;
            *) break ;;
        esac
    done < <(_gitc log --first-parent --no-show-signature --format='%H %ct' "--since=@${day}" HEAD -- 2>/dev/null)
    echo "${ver}"
}

# The account a root run works inside PANEL_DIR as: `root` only when the tree is root's in a way
# the panel user cannot arrange, else the tree's owner. Every root step in the tree asks this
# (_owner_read, choose_and_record_port, fetch_code's extract, install_deps, TREE_SUDO).
#
# It used to be `stat -c %U PANEL_DIR`, which reads the ENTRY, not the directory it leads to. The
# entry sits in the panel user's home, so that user can put anything there, and with
# fs.protected_hardlinks=0 that includes a hard link to a root-owned RELATIVE symlink
# (`ln /usr/bin/python3 ~/linuxgsm-panel` after renaming its tree to `python3.12`): a symlink entry
# owned by root that resolves into the panel's own tree. Every step then ran as root inside a tree
# the panel controls — pip installing a panel-written requirements file, the rollback's rm and tar.
# So:
#   * a real directory (not a link) is judged by its owner: the panel user cannot make a root-owned
#     one, only rename one root already left beside it, whose contents stay root's;
#   * a link counts only when root made it and it has that one name (_r26a_link_trusted's rule),
#     and its own target is beyond the panel user's reach (_r26a_fixed_target): then the target
#     directory's owner — an operator who moved the install;
#   * anything else — a link the panel user made or hard-linked, a file — is the panel user's, so
#     the step runs as that account and the kernel refuses whatever it could not do itself.
#   * and "root's" only where the panel user cannot put something else a moment later
#     (_panel_dir_fixed). The answer is used after it was given: a tree renamed away for the instant
#     of the stat, or a root-owned folder left in that home renamed into its place, answered "root",
#     and the next step ran the panel's own venv/bin/pip as root.
# Nothing there is the panel user's too, for the same reason. The one root-owned tree a fresh install
# has is its staging folder (_fresh_stage), which nobody else can reach.
_r42i_tree_owner() {
    local st mode n u t
    if [[ -n "${FRESH_STAGE:-}" ]] && [[ "${PANEL_DIR}" = "${FRESH_STAGE}/tree" ]]; then
        echo root; return 0
    fi
    st="$(stat -c '%f %h %U' -- "${PANEL_DIR}" 2>/dev/null)" || { echo "${PANEL_USER:-root}"; return 0; }
    read -r mode n u <<< "${st}"
    # A mode that is not hex (a stat that does not know %f) is judged as a link would be: unknown.
    [[ "${mode}" =~ ^[0-9a-fA-F]+$ ]] || { echo "${PANEL_USER:-root}"; return 0; }
    mode=$(( 16#${mode} & 0xF000 ))
    if [[ "${mode}" -eq $(( 0x4000 )) ]]; then
        [[ "${u}" != "root" ]] || _panel_dir_fixed || u="${PANEL_USER:-root}"
        echo "${u}"; return 0
    fi
    if [[ "${mode}" -eq $(( 0xA000 )) ]] && [[ "${u}" = "root" ]] && [[ "${n}" = "1" ]] \
       && t="$(_r26a_fixed_target "${PANEL_DIR}")" && u="$(stat -c '%U' -- "${t}" 2>/dev/null)"; then
        echo "${u}"; return 0
    fi
    echo "${PANEL_USER:-root}"
}

# Is every directory above PANEL_DIR beyond the panel user's reach, with no link among them? Then
# only root decides what PANEL_DIR is. False for the usual place, the panel user's own home; true for
# a home root made before the account existed. Fails closed, without _panel_ids too.
_panel_dir_fixed() {
    local p
    _panel_ids || return 1
    [[ "${PANEL_DIR}" = /* ]] || return 1
    p="$(dirname -- "${PANEL_DIR}")"
    while :; do
        [[ ! -L "${p}" ]] && [[ -d "${p}" ]] && _panel_cannot_write "${p}" || return 1
        [[ "${p}" != "/" ]] || return 0
        p="$(dirname -- "${p}")"
    done
}

# Print at most 64 KiB of the file $1 inside PANEL_DIR, or nothing — read AS THE OWNER of
# PANEL_DIR when this runs as root and that is someone else (_r42i_tree_owner says who, as for
# choose_and_record_port). The file is opened O_NOFOLLOW|O_NONBLOCK and must be a
# regular file, so neither a link nor a FIFO in its place is read.
#
# Why each part. Every path under PANEL_DIR is the panel user's to rename, replace or link once
# the first chown has run, and this installer runs as root on every update and self-update:
#   * a symlink — root followed it. VERSION (read when there is no .git, which the panel user can
#     delete) was printed into "Existing install detected ... (version <contents>)", and that
#     line lands in data/self-update.log, which the panel reads back: any root-only file on the
#     box, /etc/shadow or /root/.ssh/id_ed25519, handed to the panel with its whitespace stripped.
#     config.json's port read followed one too. Reading as the owner makes the kernel refuse
#     whatever the owner could not read itself — a link in a parent directory included, which
#     O_NOFOLLOW alone would not catch;
#   * a FIFO — open() blocks until a writer appears, so the root installer (and the panel's
#     update, which waits on it for 30 minutes) simply stopped;
#   * the size cap — /dev/zero is a character device and is refused, but a huge regular file
#     would otherwise be read whole into a shell variable.
_owner_read() {
    local as_owner="" owner=""
    if [[ "$(id -u)" -eq 0 ]]; then
        owner="$(_r42i_tree_owner)"
        [[ "${owner}" != "root" ]] && as_owner="sudo -u ${owner}"
    fi
    (cd / && ${as_owner} python3 -I - "$1" 2>/dev/null <<'OWNER_READ_PY') || true
import os, stat, sys
fd = os.open(sys.argv[1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY)
if not stat.S_ISREG(os.fstat(fd).st_mode):
    sys.exit(1)
sys.stdout.buffer.write(os.read(fd, 65536))
OWNER_READ_PY
}

# Give PANEL_DIR to the panel user — every entry in it EXCEPT a file with more than one name.
#
# This was `chown -R "${PANEL_USER}:${PANEL_USER}" "${PANEL_DIR}"`, as root, over a tree the panel
# user already owns on every run after the first. chown -R does not follow a SYMLINK it meets
# (-P is its default, and each link's own owner is changed), but a HARD link is not a link to
# chown: it is the target itself under a second name. With fs.protected_hardlinks=0 (the kernel's
# own default; systemd's sysctl defaults turn it on, a host or container that does not boot through
# them keeps 0) the panel user can `ln /etc/shadow ~/linuxgsm-panel/x`, and the next update handed
# /etc/shadow to it. Every update, self-update and rollback runs this, and so does a run by hand
# over a folder the panel emptied.
#
# find -P never follows a link, and -links 1 leaves out a regular file (or anything else) with a
# second name; directories cannot be hard-linked, so every one of them is taken. -execdir runs
# chown -h from inside the directory holding each entry, on "./name", so a directory swapped for a
# link part-way through cannot redirect a path to somewhere else (PATH is fixed for it: find
# refuses -execdir under a PATH with a relative entry). A git checkout and a venv hold no hard
# links of their own, so nothing the panel needs is skipped; anything that is, keeps its owner and
# is named in a warning. Returns find's status, so each caller keeps the failure handling the
# `chown -R` there had.
_chown_panel_tree() {
    local skipped rc=0
    env PATH=/usr/sbin:/usr/bin:/sbin:/bin find -P "${PANEL_DIR}" \( -type d -o -links 1 \) \
        -execdir chown -h "${PANEL_USER}:${PANEL_USER}" -- {} + || rc=$?
    skipped="$(find -P "${PANEL_DIR}" ! -type d ! -links 1 -print -quit 2>/dev/null || true)"
    if [[ -n "${skipped}" ]]; then
        warn "Left with its owner (a file with more than one name, which may be a system file):"
        warn "  ${skipped//[^[:print:]]/?} — and any others like it under ${PANEL_DIR}."
    fi
    return "${rc}"
}

# No group or world write anywhere in PANEL_DIR, and the update snapshots (data/.backups: a copy of
# data/, so the database AND the key that decrypts it, side by side) readable by their owner only.
#
# Everything the installer writes in the tree as its owner goes through `sudo -u`, and sudo opens a
# PAM session: on Ubuntu, pam_umask with login.defs' USERGROUPS_ENAB gives an account with its own
# group a umask of 0002, whatever the installer's own is. So git's checkout, the extract, pip and
# the snapshot archives were all written group-writable (code 0664, snapshots 0664 in 0775
# folders); so is everything a per-user install writes from a login shell. Nothing outside the
# account could reach them (the home and the tree are 0700), but a snapshot must not depend on its
# parents to protect the master key it holds (OWASP Secrets Management Cheat Sheet, access
# control: least privilege). The snapshots are now written under umask 077 ([1/6]); this repairs
# what any earlier run, and this run's git and pip, left behind, so it runs after every step that
# writes the tree, on every install and update.
#
# As the tree's OWNER, like TREE_SUDO, and only on what that account owns: chmod follows a link, so
# root changing modes in a tree the panel user can rearrange while it runs would change the mode of
# whatever a swapped-in link named. Files someone else owns (a snapshot root made before the
# snapshot ran as the owner) are left for the prune to age out. Never fails the run: a mode it
# could not change is reported.
ensure_tree_modes() {
    [[ -d "${PANEL_DIR}" ]] || return 0
    local as_owner="" owner rc=0 backups="${PANEL_DIR}/data/.backups"
    owner="$(id -un)"
    if [[ "$(id -u)" -eq 0 ]]; then
        owner="$(_r42i_tree_owner)"
        [[ "${owner}" != "root" ]] && as_owner="sudo -u ${owner} env -C /"
    fi
    # -H: PANEL_DIR may be an operator's link to the tree; nothing below it is followed.
    ${as_owner} env PATH=/usr/sbin:/usr/bin:/sbin:/bin find -H "${PANEL_DIR}" -path "${backups}" -prune \
        -o -user "${owner}" ! -type l -perm /022 -execdir chmod go-w -- {} + 2>/dev/null || rc=1
    if [[ -d "${backups}" ]]; then
        ${as_owner} env PATH=/usr/sbin:/usr/bin:/sbin:/bin find -H "${backups}" \
            -user "${owner}" ! -type l -perm /077 -execdir chmod go-rwx -- {} + 2>/dev/null || rc=1
    fi
    [[ "${rc}" -eq 0 ]] || warn "Some files in ${PANEL_DIR} kept a group or world permission (they could not be changed)."
    return 0
}

# Port the panel serves on (from data/config.json), default 5000. Read through _owner_read, for
# the reasons given there; anything that is not a JSON object with an integer port reads as 5000.
panel_port() {
    local p
    p="$(_r26a_cfg_port)" || p=""
    echo "${p:-5000}"
}

# config.json's port as the panel reads it, or nothing when config.json could not be read. As the
# panel reads it (panel.core.config._r26a_port, the boot's own rule): ASCII digits in 1..65535 and
# not a JSON true/false, anything else 5000, which is what the panel then binds. This took int() of
# the raw value, so a hand-edited 0, 70000 or `true` opened, recorded and printed a port the panel
# never listened on. And "could not be read" is no reading: panel_port says 5000 for it, which
# _r25j_panel_port_to_record took as config.json's and recorded over the real port.
_r26a_cfg_port() {
    local cfg="${PANEL_DIR}/data/config.json"
    if [[ ! -f "${cfg}" ]]; then
        echo 5000; return 0
    fi
    _owner_read "${cfg}" | python3 -I -c '
import json, re, sys
c = json.load(sys.stdin)
if not isinstance(c, dict):
    sys.exit(1)
v = c.get("port")
s = "" if v is None or isinstance(v, bool) else str(v).strip()
ok = re.fullmatch(r"[+-]?[0-9]+", s) is not None and 1 <= int(s) <= 65535
print(int(s) if ok else 5000)' 2>/dev/null
}

# The first-run wizard's one-time setup token, for the link the banner prints. Until the first
# admin exists the wizard answers only to a browser that shows it — otherwise whoever reached the
# port first (this script opens it) created the superadmin. Empty once setup has an administrator
# (manage.py refuses then), or when it cannot be read; the banner then prints the plain address.
#
# AS THE PANEL'S ACCOUNT: `manage.py setup-token` creates data/setup_token 0600 as that account,
# and data/ is theirs, so root reading a path in it would follow a symlink they planted. What it
# prints is matched against the token's own alphabet before it reaches the terminal, so the
# panel's code cannot put escape sequences on root's screen through it.
setup_link_token() {
    local as_owner="" tok=""
    if [[ "$(id -u)" -eq 0 ]] && [[ -n "${PANEL_USER:-}" ]] && [[ "${PANEL_USER}" != "root" ]]; then
        as_owner="sudo -u ${PANEL_USER}"
    fi
    tok="$(cd / && ${as_owner} "${PANEL_DIR}/venv/bin/python" "$(panel_file manage.py)" \
               setup-token --raw 2>/dev/null | tail -n 1)" || return 0
    if [[ "${tok}" =~ ^[A-Za-z0-9_-]{20,128}$ ]]; then
        printf '%s' "${tok}"
    fi
    return 0
}

# Pick a free listen port and record it in data/config.json before the first boot. If the
# desired port (5000, or a previously configured one) is already taken by another service,
# the panel would fail to bind — so probe upward for a free port and persist the choice so
# the first start, the health check, and the firewall step all agree. Prints the chosen port.
#
# AS THE OWNER of PANEL_DIR when that is not root. Every path this writes is inside data/, and on
# a root install data/ belongs to the panel user, who can bring a run by hand here by deleting its own
# app.py. As root, open("w"), os.replace and os.chmod follow a symlink the
# panel user planted there (config.json.tmp used to be a fixed name), so root truncated, rewrote
# and chmodded a file of the panel user's choosing. Dropping to the owner makes the kernel refuse
# that. The script also refuses symlinks and uses an O_EXCL temp file itself, for the one case
# that stays root: a tree of root's where nobody else can put another (_r42i_tree_owner).
choose_and_record_port() {
    local desired="${1:-5000}" as_owner="" owner=""
    if [[ "$(id -u)" -eq 0 ]]; then
        owner="$(_r42i_tree_owner)"
        [[ "${owner}" != "root" ]] && as_owner="sudo -u ${owner}"
    fi
    ${as_owner} python3 -I - "${desired}" "${PANEL_DIR}/data/config.json" <<'PYEOF'
import json, os, socket, sys, tempfile
desired, cfg_path = int(sys.argv[1]), sys.argv[2]

def free(p):
    # Free = we can bind a fresh listening socket on it (an active listener makes bind fail
    # with EADDRINUSE regardless of SO_REUSEADDR). IPv4 is what the panel binds by default.
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind(("0.0.0.0", p))
        return True
    except OSError:
        return False
    finally:
        s.close()

port = None
# Never past 65535: bind() raises OverflowError there, not OSError, and the traceback read as
# "No free port" for a range the message then printed as running past the last port.
for cand in range(desired, min(desired + 51, 65536)):   # 5000..5050 — plenty of headroom
    if free(cand):
        port = cand
        break

# Exhausting the range is a THIRD answer, and it used to print as the happiest of the other two.
# `port` started at `desired` — the value the loop's own first iteration had just measured as BUSY
# — so a host with nothing free in 5000..5050 wrote 5000 into config.json and the caller, which
# compares only against the input, printed "✓ Port 5000 is free for the panel". The service then
# could not bind, systemd restarted it every 5s under Restart=always, the health check timed out,
# and the operator was sent to the logs having been told the port was free. Record nothing and
# print nothing; the caller turns the empty answer into a die() naming the range.
if port is None:
    raise SystemExit(0)

data_dir = os.path.dirname(cfg_path)
os.makedirs(data_dir, exist_ok=True)
# Never write through a link: open(), os.chmod and a fixed temp name all follow one.
if os.path.islink(data_dir) or os.path.islink(cfg_path):
    sys.stderr.write("Refusing to record the port: %s or its config.json is a symbolic link.\n"
                     % data_dir)
    raise SystemExit(3)
# A config.json that is there but does not read as an object is refused, as the panel's own
# save_config refuses it. It was read as {} and replaced by {"port": N}: every setting in a file
# with one hand-edit typo (setup_complete, the Tailscale keys) was gone, where the panel keeps the
# file for a one-character fix. And a valid non-object (`[]`) died in a traceback here.
cfg = {}
if os.path.lexists(cfg_path):
    try:
        with open(cfg_path) as f:
            cfg = json.load(f)
    except (OSError, ValueError):
        cfg = None
    if not isinstance(cfg, dict):
        sys.stderr.write("Refusing to record the port: %s is not a settings file the panel can "
                         "read. Fix it, or move it aside, and re-run.\n" % cfg_path)
        raise SystemExit(4)
cfg["port"] = port
try:
    os.chmod(data_dir, 0o700)   # owner-only: keep the DB/keys/config out of other local users' reach
except OSError:
    pass
# mkstemp opens O_CREAT|O_EXCL|O_NOFOLLOW under a random name, 0600 from the start.
fd, tmp = tempfile.mkstemp(dir=data_dir, prefix=".config.json.")
try:
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f, indent=2)
    os.replace(tmp, cfg_path)
except BaseException:
    try:
        os.unlink(tmp)
    except OSError:
        pass
    raise
print(port)
PYEOF
}

# Return the HTTP status of a URL as a 3-digit string ("000" if unreachable),
# using curl if present and falling back to python3 (always available here) so a
# host without curl still gets a real health check instead of a false rollback.
# -k / unverified SSL: the panel may serve its own self-signed cert, so accept it here
# (this is a loopback health check, not a trust decision).
_http_code() {
    local url="$1"
    if command -v curl >/dev/null 2>&1; then
        curl -k -s -o /dev/null -w '%{http_code}' --max-time 3 "${url}" 2>/dev/null || true
    else
        python3 -I - "${url}" 2>/dev/null <<'PY' || true
import sys, ssl, urllib.request, urllib.error
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
try:
    print(urllib.request.urlopen(sys.argv[1], timeout=3, context=ctx).getcode())
except urllib.error.HTTPError as e:
    print(e.code)
except Exception:
    print("000")
PY
    fi
}

# Poll the running service until it serves HTTP without a server error.
# Success = systemd reports active AND GET / returns a non-5xx HTTP status
# (302 to the login/setup page is the normal healthy response). This catches the
# common breakages: crash-on-boot, failed DB migration, missing dependency,
# syntax error, or a template that 500s on the entry page.
# The panel may listen on either http or self-signed https (the default for a plain
# public install), so probe both and record which one answered in PANEL_SCHEME for the
# post-install URL banner.
PANEL_SCHEME="http"
health_check() {
    local port; port="$(panel_port)"
    local tries=30 code scheme
    for _ in $(seq 1 "${tries}"); do
        if [[ "$(svc_active)" = "active" ]]; then
            for scheme in https http; do
                code="$(_http_code "${scheme}://127.0.0.1:${port}/")"
                code="${code:-000}"
                # Healthy = a real HTTP response that isn't a server error. 000 = no
                # connection (wrong scheme / still booting), 5xx = app errored on boot.
                case "${code}" in
                    000|5??|"") : ;;
                    [1-4][0-9][0-9]) HEALTH_CODE="${code}"; PANEL_SCHEME="${scheme}"; return 0 ;;
                esac
            done
        fi
        sleep 1
    done
    HEALTH_CODE="${code:-000}"
    return 1
}

# The scheme the RUNNING panel answers on now: https, http, or unknown (no answer, or a server
# error). One probe of each, each bounded by _http_code's own 3 s. An update reads it before it
# stops the service, so the HTTPS hint afterwards can tell a real switch from a panel that already
# served HTTPS. "unknown" is never read as "unchanged": a panel that was down still gets the hint.
panel_scheme_now() {
    local port code scheme
    port="$(panel_port)"
    for scheme in https http; do
        code="$(_http_code "${scheme}://127.0.0.1:${port}/")"
        case "${code:-000}" in
            [1-4][0-9][0-9]) echo "${scheme}"; return 0 ;;
        esac
    done
    echo "unknown"
}

# The panel's own Tailscale Serve address, read from the HOST (tailscale_setup_done is only a
# config claim): the :443 route at tailscale_mount that proxies loopback on the panel's port on an
# https backend, as https://<node name><mount>. Empty when there is none, or Serve, the name or the
# mount cannot be read. Read-only and bounded; what it prints is held to a host-name and mount
# shape before it reaches the terminal.
panel_serve_url() {
    local cfg="${PANEL_DIR}/data/config.json" mount js
    command -v tailscale >/dev/null 2>&1 || return 0
    [[ -f "${cfg}" ]] || return 0
    mount="$(_owner_read "${cfg}" | python3 -I -c "import json,sys;print(json.load(sys.stdin).get('tailscale_mount') or '/')" 2>/dev/null)" || return 0
    js="$(timeout 10 tailscale serve status --json 2>/dev/null)" || return 0
    printf '%s' "${js}" | python3 -I -c '
import json, re, sys
port, mount = sys.argv[1], sys.argv[2].rstrip("/") or "/"
sc = json.loads(sys.stdin.read() or "{}") or {}
plain = re.compile(r"/|(?:/[A-Za-z0-9][A-Za-z0-9._-]{0,31}){1,3}").fullmatch
for hp, web in sorted((sc.get("Web") or {}).items()):
    host, _, lport = hp.rpartition(":")
    if lport != "443" or not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", host) or not plain(mount):
        continue
    for m, h in sorted(((web or {}).get("Handlers") or {}).items()):
        proxy = str((h or {}).get("Proxy") or "")
        thost, _, tport = proxy.split("://", 1)[-1].split("/", 1)[0].rpartition(":")
        if ((m.rstrip("/") or "/") == mount and proxy.startswith("https")
                and thost in ("127.0.0.1", "localhost", "::1", "[::1]") and tport == port):
            print("https://" + host + ("" if mount == "/" else mount))
            sys.exit(0)
' "$(panel_port)" "${mount}" 2>/dev/null || true
}

# The panel port's state in UFW: open, closed, inactive, or unknown when ufw would not answer.
# Never prompts: a non-root run asks `sudo -n`, which fails rather than asking for a password.
ufw_port_state() {
    local port="$1" out="" line spec item
    local -a sudo_n=() items=()
    command -v ufw >/dev/null 2>&1 || { echo inactive; return 0; }
    [[ "$(id -u)" -eq 0 ]] || sudo_n=(sudo -n)
    out="$(timeout 10 "${sudo_n[@]}" ufw status 2>/dev/null)" || true
    case "${out}" in
        *"Status: active"*) ;;
        *"Status: inactive"*) echo inactive; return 0 ;;
        *) echo unknown; return 0 ;;
    esac
    # Open to the PUBLIC: the From column is Anywhere. A rule for this port from one range only (a
    # Tailscale-only `5000/tcp ALLOW 100.64.0.0/10`) read as "open", and the address printed for it
    # was one the firewall drops.
    # The IPv4 rule decides (the address printed for it is IPv4), and the FIRST matching rule
    # wins in UFW: a DENY/REJECT from Anywhere listed before the ALLOW leaves the port closed.
    while IFS= read -r line; do
        # A port RANGE or LIST covering the port (`5000:5010/tcp DENY Anywhere`) is a rule for it,
        # read as the fresh install's check reads it: a range DENY above the ALLOW printed a public
        # address the firewall drops, and a range ALLOW printed none.
        spec="${line%%[[:space:]]*}"
        if [[ "${spec}" =~ ^[0-9][0-9,:]*/tcp$ ]] && [[ "${spec}" == *[,:]* ]]; then
            IFS=, read -r -a items <<< "${spec%/tcp}"
            for item in "${items[@]}"; do
                if { [[ "${item}" =~ ^([0-9]+):([0-9]+)$ ]] \
                        && (( port >= BASH_REMATCH[1] && port <= BASH_REMATCH[2] )); } \
                        || [[ "${item}" == "${port}" ]]; then
                    line="${port}/tcp${line#"${spec}"}"
                    break
                fi
            done
        fi
        if [[ "${line}" =~ ^${port}(/tcp)?[[:space:]]+(DENY|REJECT)([[:space:]]+IN)?[[:space:]]+Anywhere ]]; then
            echo closed; return 0
        fi
        if [[ "${line}" =~ ^${port}(/tcp)?[[:space:]]+(ALLOW|LIMIT)([[:space:]]+IN)?[[:space:]]+Anywhere ]]; then
            echo open; return 0
        fi
    done <<< "${out}"
    echo closed
}

# This host's own address, for when no lookup service answered: its first public IPv4 one, else
# its first global IPv6 one, else its first IPv4 one, else its first address of any kind. `hostname -I`
# lists IPv6 too and in no fixed order, and the firewall verdict printed beside the address reads
# the IPv4 rule. But once the IPv4 lookups have failed, an IPv4 that is private (docker0's
# 172.17.0.1, a LAN 192.168.x, the tailnet's 100.64/10) is not the way in from outside: an
# IPv6-only VPS with docker printed http://172.17.0.1:5000/setup?token=… as its public address. A
# host with no global IPv6 still gets its (LAN) IPv4 one. Global means neither link-local
# (fe80::/10) nor unique-local (fc00::/7): a ULA is the IPv6 twin of those private ranges — the
# tailnet's fd7a:115c:a1e0::/48, docker's and LXD's fd00::/8 bridges — and it beat the LAN IPv4.
# The caller brackets an IPv6 answer.
host_addr_fallback() {
    hostname -I 2>/dev/null | awk -v only="${1:-}" '{ for (i = 1; i <= NF; i++) { a = $i
            if (first == "") first = a
            if (a ~ /:/) { if (v6 == "" && a !~ /^[fF][eE][89aAbB][0-9a-fA-F]:/ && a !~ /^[fF][cCdD][0-9a-fA-F][0-9a-fA-F]:/) v6 = a; continue }
            if (v4 == "") v4 = a
            if (a ~ /^(10|127)\./ || a ~ /^169\.254\./ || a ~ /^192\.168\./ \
                || a ~ /^172\.(1[6-9]|2[0-9]|3[01])\./ || a ~ /^100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\./) continue
            print a; f = 1; exit } }
        END { if (!f && only == "") { if (v6 != "") print v6; else if (v4 != "") print v4; else if (first != "") print first } }'
}

# After an update, say the panel serves HTTPS now — only when that is NEWS, and only with addresses
# that reach it. It printed on EVERY update of a panel that terminates its own TLS ("This panel now
# serves HTTPS. Open it at https://<public ip>:5000"), with nothing recording what it served
# before: on a host behind Tailscale Serve with the port closed in UFW it handed out a public
# address the firewall drops, and told an operator with Serve already up to "set up Tailscale".
# `pre` is panel_scheme_now's answer before the update ("unknown" still gets the hint), `post`
# health_check's PANEL_SCHEME. The public address is fetched only when it will be printed.
_post_update_scheme_hint() {
    local pre="$1" post="$2" port ts_url ufw ip note=""
    [[ "${post}" = "https" ]] || return 0
    [[ "${pre}" != "https" ]] || return 0
    port="$(panel_port)"
    ts_url="$(panel_serve_url)"
    ufw="$(ufw_port_state "${port}")"
    echo ""
    if [[ "${pre}" = "http" ]]; then
        echo -e "  ${YELLOW}This panel now serves HTTPS on port ${port} (it served plain HTTP before this update).${NC}"
    else
        echo -e "  ${YELLOW}This panel serves HTTPS on port ${port} (it was not answering before this update).${NC}"
    fi
    echo -e "  ${YELLOW}An http:// address to that port will NOT load (ERR_EMPTY_RESPONSE) — use https://.${NC}"
    [[ -z "${ts_url}" ]] || echo -e "  Through Tailscale Serve it is at ${CYAN}${ts_url}${NC} (a trusted certificate)."
    if [[ "${ufw}" != "closed" ]]; then
        # The host's own public IPv4 first; only behind NAT is an outside service asked.
        ip="$(host_addr_fallback public4)"
        [[ -n "${ip}" ]] || ip="$(curl -fsS --max-time 5 https://api.ipify.org 2>/dev/null \
            || host_addr_fallback)"
        # An IPv6-only host's address goes in brackets, or the printed URL opens nothing.
        [[ "${ip}" != *:* ]] || ip="[${ip}]"
        [[ "${ufw}" != "unknown" ]] || note="  ${YELLOW}(firewall state unknown — check 'sudo ufw status')${NC}"
        echo -e "  Directly: ${CYAN}https://${ip:-<your-ip>}:${port}${NC}${note}"
        echo -e "  ${YELLOW}Its built-in cert is self-signed, so the browser shows a one-time \"not private\"${NC}"
        echo -e "  ${YELLOW}warning there — click Advanced → Proceed.${NC}"
    fi
    if [[ -z "${ts_url}" ]]; then
        echo -e "  ${YELLOW}Set up Tailscale Serve or a domain for a trusted cert.${NC}"
    fi
}

# Run git inside PANEL_DIR as the account that owns the tree, never as root in a tree another account
# controls. When the panel self-updates on a root/system-service install, this script runs as root
# but the checkout is owned by the service user, so git runs as that user (root needs no password
# for sudo -u).
#
# Who that is comes from PANEL_DIR itself, judged without following it (_r42i_tree_owner), not from
# PANEL_DIR/.git. The account was `stat -c %U` of the .git entry, tested with `-d` on every call, and
# an empty answer or "root" ran plain git as root. The panel account owns PANEL_DIR, so it could
# rename .git away for the instant of that test (or, with fs.protected_hardlinks=0, put a hard link to
# a root-owned symlink there, which reads as root's), and root then ran git in a tree the panel
# controls. git's own ownership check did not stop it: as root it also trusts the uid in SUDO_UID
# (git-config(1), safe.directory), and the helper keeps SUDO_UID set to the panel's uid for the
# installer. With .git gone, git walked up and used a repository in the panel's home instead. So
# the panel's own config and hooks (core.hooksPath, a reference-transaction hook) ran as root on the
# next fetch or reset — on a self-update the panel can ask for at will. Now:
#   * the tree's owner, when it is not root, runs every call, whatever .git is at that moment;
#   * GIT_CEILING_DIRECTORIES stops git at PANEL_DIR, so a missing .git is an error, never a walk up
#     into the panel user's home;
#   * root runs git only in a directory it has OPENED without following a link and found root's,
#     whose .git is a real directory that is root's too (no account but root can make either), from
#     inside that directory (fchdir) with GIT_DIR set to it, and with SUDO_UID/SUDO_GID/SUDO_USER
#     removed, so nothing swapped in after the owner was judged is used;
#   * when the owner cannot be settled (no PANEL_USER for a link the panel made, an operator's link
#     whose target cannot be confirmed), git does not run.
# OWASP has no cheat sheet for this (OS privilege separation; the CI/CD Security Cheat Sheet covers
# pipelines, not an installer's own git); the authority is git-config(1), safe.directory.
#
# gc.autoDetach=false: a command that leaves many loose objects starts `git gc --auto`, which by
# default forks into the background and keeps deleting loose objects after git returns. The update's
# next step (_chown_panel_tree's find -execdir chown) then walked .git/objects while gc removed what
# it had listed, find exited non-zero on "No such file or directory", and the update rolled back
# (deploy of 9b455f4b, 2026-11-18). In the foreground, gc finishes before this function returns.
# Newer git runs `git maintenance run --auto` instead, which reads maintenance.autoDetach first.
_gitc() {
    local -a gitv=(git -c gc.autoDetach=false -c maintenance.autoDetach=false)
    local owner dir="${PANEL_DIR}" ceil
    ceil="$(dirname -- "${PANEL_DIR}")"
    if [[ "$(id -u)" -ne 0 ]]; then
        GIT_CEILING_DIRECTORIES="${ceil}" "${gitv[@]}" -C "${dir}" "$@"
        return
    fi
    owner="$(_r42i_tree_owner)"
    # An operator's link (root made it, its target beyond the panel user's reach): git runs in that
    # target, named directly, so a link swapped in after this point is never followed.
    if [[ -L "${PANEL_DIR}" ]] && [[ "${owner}" != "${PANEL_USER:-}" ]]; then
        dir="$(_r26a_fixed_target "${PANEL_DIR}")" && ceil="$(dirname -- "${dir}")" || owner=""
    fi
    case "${owner}" in
        "")
            echo "git was not run in ${PANEL_DIR}: who owns it could not be settled." >&2
            return 1 ;;
        root)
            python3 -I - "${dir}" "${gitv[@]}" "$@" <<'GITC_ROOT_PY'
import os, stat, sys
try:
    fd = os.open(sys.argv[1], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    if os.fstat(fd).st_uid != 0:
        raise PermissionError(1, "the folder is not root's")
    os.fchdir(fd)
    gd = os.lstat(".git")
    if not stat.S_ISDIR(gd.st_mode) or gd.st_uid != 0:
        raise PermissionError(1, "its .git is not a folder of root's")
except OSError as e:
    sys.stderr.write("git was not run as root in %s: %s\n" % (sys.argv[1], e.strerror or e))
    sys.exit(1)
env = {k: v for k, v in os.environ.items()
       if k not in ("SUDO_UID", "SUDO_GID", "SUDO_USER", "GIT_CEILING_DIRECTORIES", "GIT_COMMON_DIR")}
env.update(GIT_DIR=".git", GIT_WORK_TREE=".")
os.execvpe(sys.argv[2], sys.argv[2:], env)
GITC_ROOT_PY
            ;;
        *)
            sudo -u "${owner}" env GIT_CEILING_DIRECTORIES="${ceil}" "${gitv[@]}" -C "${dir}" "$@" ;;
    esac
}

# The branch's remote-tracking ref is always named IN FULL (refs/remotes/origin/<branch>), both
# fetched into and read. git resolves a bare `origin/main` as refs/origin/main,
# refs/tags/origin/main, refs/heads/origin/main and only THEN refs/remotes/origin/main
# (gitrevisions), and the clone and fetch_code's fetches bring tags along. So a tag pushed to the
# repository under the name `origin/main` shadowed the branch: an update reset the checkout to a
# commit that was never on main, and the checks that were meant to stop it read the tag too.
#
# A full name is still only a NAME to that lookup, though. When refs/remotes/origin/<branch> does
# not exist (a branch pruned upstream, or a clone that never fetched it), git carries on to
# refs/tags/refs/remotes/origin/<branch>, and a tag of that name answers for the branch. So the
# ref is confirmed to exist, by exactly that name, before anything reads it. $1 is the git to ask.
_ref_exists() {
    "$1" show-ref --verify --quiet "$2"
}

# Fetch the tracked branch INTO its remote-tracking ref, both sides named in full.
#   * The source is refs/heads/<branch>. A bare `main` is looked up on the remote like any other
#     name, and a TAG named `main` wins over the branch — and then the remote-tracking ref is
#     never moved at all.
#   * The destination is spelled out rather than left to the remote's configured refspec. Without
#     one, git updates refs/remotes/origin/<branch> only when that refspec covers it: in a
#     single-branch clone of main that tracks another branch it does not, the fetch landed in
#     FETCH_HEAD alone, and the tracking ref stayed missing (or stale) for every read after it.
#   * --no-tags: with a destination git would follow tags into the fetched history. Nothing here
#     reads a tag.
# Any arguments are extra fetch options (_fetch_branch_history passes --unshallow).
_fetch_branch() {
    _gitc fetch --quiet --no-tags "$@" origin \
        "+refs/heads/${DEFAULT_BRANCH}:refs/remotes/origin/${DEFAULT_BRANCH}"
}

# _fetch_branch, bringing the branch's WHOLE history down when this clone is shallow (the installer
# clones --depth 1). resolve_update_target decides on what this fetches, and fetch_code, which
# unshallows first, then decides again; on a shallow clone the two saw different histories and
# could disagree:
#   * an older verified pin was not in the clone at all, so it read as "not verified" and the
#     update held, warning that the pin was not on the branch, when it was;
#   * a pin the fetch did bring in (a foxtrot push brings main's older line along with it) could
#     not be seen to be HEAD's ancestor past the shallow boundary, so "never backwards" did not
#     fire: resolve_update_target chose the pin, and fetch_code, unshallowed a moment later, kept
#     HEAD. A snapshot and a restart that ended where they started.
# Unshallowing adds history to the object store and changes nothing else: not the working tree,
# not HEAD, no ref but the tracking ref, no config. So resolve_update_target stays read-only in the
# sense it exists for: nothing it does needs a snapshot or a restart. It happens once (a complete
# clone skips it) and for this branch only. If the deepening fetch fails the plain one is tried,
# and the decision is made on the history there is, as before.
_fetch_branch_history() {
    if [[ "$(_gitc rev-parse --is-shallow-repository 2>/dev/null)" = "true" ]] \
       && _fetch_branch --unshallow 2>/dev/null; then
        return 0
    fi
    _fetch_branch
}

# Is commit $2 (a FULL id) on the FIRST-PARENT line of ref $3 — the branch's own history, not
# merely something it reaches? $1 is the git to ask.
#
# "An ancestor of the branch" was the test, and it admits more than it should. A pull request
# merged with a merge commit brings every one of its commits into the branch's ancestry, including
# an intermediate commit whose change was reverted before the merge: never the branch's tip, never
# what the branch's CI ran, and still an ancestor. The first-parent line never holds what a merge
# brought in through its second parent, so that is what a verified pin, or a commit root stages
# from, has to be on.
#
# What the line does hold: the commits the branch's tip has been at, each commit of a push of
# several, and each commit of a rebase merge. With one exception, which runs the other way: a push
# that FAST-FORWARDS the branch onto a commit of another branch that had the branch merged into it
# (a "foxtrot" merge — this repository's 7e38da7 did it once) puts the commits the branch was at
# before on that merge's second parent, and they leave the line. A pin on one of them can no longer
# be verified, and the update does not move to it (see _choose_update_target for what it does);
# root stages nothing from a checkout sitting on one until an update moves it forward.
#
# Streamed through awk, which reads to the end whatever it finds. Two shapes that look the same
# are not:
#   * `rev-list | grep -q` — grep exits at the first match, rev-list then dies of SIGPIPE writing
#     the rest, and under pipefail the test fails exactly when the commit IS there. On a history
#     of a few hundred commits it happens nearly every time.
#   * `grep -q <<< "$(rev-list …)"` — bash writes a here-string over 64 KiB to a temp file in
#     $TMPDIR (or /tmp). main's line passes that size at about 1,600 commits, and on a host whose
#     /tmp is full or read-only the check then fails having read nothing: the verified pin was
#     dropped and root refused to stage, silently.
# $2 is a full commit id (hex), so awk's escape processing of -v values changes nothing in it.
# `($0 "")` makes the comparison a STRING one. awk compares two values that both look numeric as
# numbers (mawk, Ubuntu's awk, and gawk alike), and a hex id made of digits and one 'e' does:
# every "0e<digits>" is 0, so `$0 == want` called two different ids equal.
_on_first_parent_line() {
    [[ -n "$2" ]] || return 1
    "$1" rev-list --first-parent "$3" 2>/dev/null \
        | awk -v want="$2" '($0 "") == want { found = 1 } END { exit !found }'
}

# ── Release signatures ─────────────────────────────────────────────────────────────────────────
# Every commit on main is a GitHub squash merge, signed by GitHub's own key, so a signature GitHub
# makes proves nothing against someone who takes over the project's GitHub account: they could
# merge anything, and every panel would install it. So an update moves a checkout only to a commit
# that ALSO carries a signature made with the release SSH key, which is kept off GitHub
# (tools/sign-release.sh makes it).
#
#   * What is signed is a message this script BUILDS from the commit it is about to install and the
#     branch it tracks (_release_message). Nothing it verifies is read from the network but the
#     signature itself, so a signature for one commit, or one branch, never passes for another.
#   * Signatures live on the branch release-signatures, as <branch>/<sha>.sig. That branch holds
#     no code. It is fetched by its full name into one fixed ref (RELEASE_SIG_REF), never through a
#     tag, and read with cat-file from there.
#   * The key it is checked against is the one ALREADY ON THIS HOST, never the target commit's
#     (_release_key_file). A new key therefore arrives only inside a release the current key
#     signed, and a commit that names its own key vouches for nothing.
#
# Anything that cannot be read is a NO: no key, no signature ref, a failed fetch, no ssh-keygen or
# one too old to verify (-Y verify is OpenSSH 8.2, older than every Ubuntu this supports).
RELEASE_SIG_NS="linuxgsm-panel-release"
RELEASE_SIG_BRANCH="release-signatures"
RELEASE_SIG_REF="refs/linuxgsm-panel/release-signatures"
RELEASE_SIGNERS="release-signers"
RELEASE_SIG_FETCHED=0
# The override for a lost key (see _unsigned_override): exactly this value, on a run a person
# started by hand.
UNSIGNED_OVERRIDE="${PANEL_ALLOW_UNSIGNED_UPDATE:-}"

# The exact text a release signature covers. tools/sign-release.sh builds the same three lines.
_release_message() {
    printf 'linuxgsm-panel release\nbranch %s\ncommit %s\n' "$1" "$2"
}

# Fetch the signatures branch into RELEASE_SIG_REF, both sides named in full and --no-tags, like
# _fetch_branch. RELEASE_SIG_FETCHED says whether THIS run's fetch worked: a ref left by an earlier
# run is not read when this one could not refresh it.
_fetch_release_signatures() {
    RELEASE_SIG_FETCHED=0
    _gitc fetch --quiet --no-tags origin \
        "+refs/heads/${RELEASE_SIG_BRANCH}:${RELEASE_SIG_REF}" 2>/dev/null || return 1
    RELEASE_SIG_FETCHED=1
}

# May this run install a commit no release key signed? Only when a person asked for it by hand:
# PANEL_ALLOW_UNSIGNED_UPDATE=1, on a run the panel did not start (_panel_started_run). That is the
# way back after the private key is lost: commit the new public key to release-signers on main,
# then on each host run, as root (over SSH, not in the panel's own terminal, which counts as the
# panel):
#     cd / && sudo PANEL_ALLOW_UNSIGNED_UPDATE=1 bash /usr/local/lib/linuxgsm-panel/install.sh
# The panel cannot pass it. Its root route is the helper's panel-self-update verb, which builds
# the installer's environment from nothing (_clean_env) and sets PANEL_SELF_UPDATE; sudo's
# env_reset drops it before that; and SUDO_UID names the panel's account, which _panel_started_run
# also refuses. The panel's own wrapper script (the path without the helper) unsets it.
#
# On a PER-USER install the run is the panel's own account, and the override is honoured on a
# run by hand there too. It grants nothing new: that account owns the checkout and the install.sh
# it runs, so it can already put any commit in place (`git reset --hard`) without asking this.
_unsigned_override() {
    [[ "${UNSIGNED_OVERRIDE}" = "1" ]] || return 1
    _panel_started_run && return 1
    return 0
}

# The release key this host trusts, as a file to hand ssh-keygen; prints its path. $1 is a
# private temporary directory the caller removes.
#   * As ROOT: ${HELPER_DIR}/release-signers, root-owned. install_root_tools places it from
#     root's own source (stage_root_source), never from the panel-owned checkout. When it is not
#     there yet — the first update after a host took this version through an OLDER installer,
#     whose install_root_tools did not know the file — it is taken from root's own clone at root's
#     source floor: the commit root last staged its own installer from, which is this very
#     installer's commit. A floor without the file (the seed predates it) is a NO.
#   * As the account that owns the checkout (a per-user install): the INSTALLED commit's copy,
#     read from HEAD's blob before anything moves HEAD. That account runs the checkout's own
#     install.sh, so this is the key that installer came with.
_release_key_file() {
    local dir="$1" floor=""
    if [[ "$(id -u)" -eq 0 ]]; then
        if [[ -f "${HELPER_DIR}/${RELEASE_SIGNERS}" ]] && [[ ! -L "${HELPER_DIR}/${RELEASE_SIGNERS}" ]]; then
            printf '%s\n' "${HELPER_DIR}/${RELEASE_SIGNERS}"
            return 0
        fi
        [[ -f "${ROOT_SRC_FLOOR_FILE}" ]] || return 1
        floor="$(_source_floor 2>/dev/null)" || return 1
        { _rootgit cat-file blob "${floor}:${MOVED_DIR}/${RELEASE_SIGNERS}" \
            || _rootgit cat-file blob "${floor}:${RELEASE_SIGNERS}"; } > "${dir}/key" 2>/dev/null || return 1
    else
        [[ -d "${PANEL_DIR}/.git" ]] || return 1
        { _gitc cat-file blob "HEAD:${MOVED_DIR}/${RELEASE_SIGNERS}" \
            || _gitc cat-file blob "HEAD:${RELEASE_SIGNERS}"; } > "${dir}/key" 2>/dev/null || return 1
    fi
    [[ -s "${dir}/key" ]] || return 1
    printf '%s\n' "${dir}/key"
}

# Is commit $3 (a full id) signed for branch $4 by this host's release key? $1 is the git to read
# the signature with, $2 the ref holding the signatures. Returns 0 only when ssh-keygen verified
# it; everything else, unreadable included, is 1. When $5 is given, it names the key file and
# _release_key_file is not asked.
_release_signed() {
    local g="$1" ref="$2" sha="$3" br="$4" key="${5:-}" dir="" rc=1
    case "${sha}" in ""|*[!0-9a-f]*) return 1 ;; esac
    [[ "${#sha}" -eq 40 ]] || return 1
    command -v ssh-keygen >/dev/null 2>&1 || return 1
    _ref_exists "${g}" "${ref}" || return 1
    dir="$(mktemp -d 2>/dev/null)" || return 1
    if { [[ -n "${key}" ]] || key="$(_release_key_file "${dir}")"; } \
       && "${g}" cat-file blob "${ref}:${br}/${sha}.sig" > "${dir}/sig" 2>/dev/null \
       && [[ -s "${dir}/sig" ]] \
       && _release_message "${br}" "${sha}" \
          | env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin ssh-keygen -Y verify -f "${key}" \
                -I release -n "${RELEASE_SIG_NS}" -s "${dir}/sig" >/dev/null 2>&1; then
        rc=0
    fi
    rm -rf -- "${dir}" 2>/dev/null || true
    return "${rc}"
}

# The update's gate: may it move this checkout to $1, on DEFAULT_BRANCH? Yes only when this run
# fetched the signatures and the commit is signed for the branch, or a person overrode it by hand.
# Sets RELEASE_SIG_WHY to why not.
_update_target_signed() {
    RELEASE_SIG_WHY=""
    if [[ "${RELEASE_SIG_FETCHED}" -eq 1 ]] && _release_signed _gitc "${RELEASE_SIG_REF}" "$1" "${DEFAULT_BRANCH}"; then
        return 0
    fi
    if _unsigned_override; then
        warn "Installing ${1:0:10} WITHOUT a release signature: PANEL_ALLOW_UNSIGNED_UPDATE=1 was given by hand." >&2
        return 0
    fi
    # The reason is what is really missing. A root run whose host has no root-owned key file yet
    # but a key at root's source floor (_release_key_file uses it) HAS a key: it was told "this host
    # has no release key" and to rerun with PANEL_ALLOW_UNSIGNED_UPDATE=1, which installs the
    # unsigned commit and stages root's helper from it, the step this gate exists to stop. And with
    # no ssh-keygen nothing can be verified at all, which is not "not signed".
    if [[ "${RELEASE_SIG_FETCHED}" -ne 1 ]]; then
        RELEASE_SIG_WHY="the release signatures could not be fetched"
    elif ! command -v ssh-keygen >/dev/null 2>&1; then
        RELEASE_SIG_WHY="ssh-keygen is not installed, so no release signature can be checked; install the openssh-client package and run the update again"
    else
        local kd=""
        kd="$(mktemp -d 2>/dev/null)" || kd=""
        if [[ -n "${kd}" ]] && _release_key_file "${kd}" >/dev/null; then
            RELEASE_SIG_WHY="commit ${1} is not signed with this host's release key for ${DEFAULT_BRANCH}"
        elif [[ "$(id -u)" -eq 0 ]]; then
            RELEASE_SIG_WHY="this host has no release key (${HELPER_DIR}/${RELEASE_SIGNERS}). To recover, run as root over SSH: cd / && sudo PANEL_ALLOW_UNSIGNED_UPDATE=1 bash ${HELPER_DIR}/install.sh"
        else
            RELEASE_SIG_WHY="the installed commit has no release key (${RELEASE_SIGNERS}). To recover, run by hand: PANEL_ALLOW_UNSIGNED_UPDATE=1 bash ${PANEL_DIR}/install.sh"
        fi
        [[ -z "${kd}" ]] || rm -rf -- "${kd}" 2>/dev/null || true
    fi
    return 1
}

# The last step of _choose_update_target for a move (tip or pin): a target that is not signed is
# not moved to. It HOLDS, as an unverifiable pin does — HEAD, when HEAD is on the branch — and
# otherwise there is nothing safe to stay at, so it fails. Never some other commit instead. $1 is
# HEAD (or empty). A target that IS HEAD moves nothing and needs no signature.
_hold_unless_signed() {
    local _head="$1" _tracking="refs/remotes/origin/${DEFAULT_BRANCH}"
    [[ "${UPD_WHY}" = "tip" || "${UPD_WHY}" = "pin" ]] || return 0
    [[ "${UPD_TARGET}" != "${_head}" ]] || return 0
    _update_target_signed "${UPD_TARGET}" && return 0
    if [[ -n "${_head}" ]] && _gitc merge-base --is-ancestor "${_head}" "${_tracking}" 2>/dev/null; then
        UPD_TARGET="${_head}"; UPD_WHY="hold"; UPD_HOLD="unsigned"
        UPD_HOLD_WHY="${RELEASE_SIG_WHY}"
        return 0
    fi
    UPD_ERR="The commit this update would move to, ${UPD_TARGET}, is not a signed release: ${RELEASE_SIG_WHY}.
     This checkout (${_head:-no commit}) is not on ${DEFAULT_BRANCH} to stay at, and the update does not
     fall back to any other commit."
    UPD_TARGET=""; UPD_WHY=""; UPD_PIN=""
    return 1
}

# ── Required stops: releases an update may not skip ──────────────────────────────────────────
# A release that changes what the NEXT installer must know (release 1 of the root clean-up taught
# the updater where release 2 moves its files) is a stop. A host further behind goes to the oldest
# stop it has not installed first, and to the newest release on its next update: each step runs the
# installer the step before it placed. The list is read from the commit the update would move to,
# so a stop named after this installer shipped still counts.
UPDATE_STOPS="update-stops"

# _stop_ids <commit>: the full commit ids in <commit>'s list, one per line (the first word of each
# line that is 40 hex characters; comments and anything else are skipped).
_stop_ids() {
    _gitc cat-file blob "$1:${MOVED_DIR}/${UPDATE_STOPS}" 2>/dev/null \
        | awk '$1 ~ /^[0-9a-f]+$/ && length($1) == 40 { print $1 }'
}

# _stop_applies <stop> <head> <target>: the stop lies strictly between HEAD and the target, on the
# branch's first-parent line. Forward only: HEAD must be its ancestor, so a stop never moves a
# checkout backwards or sideways.
_stop_applies() {
    [[ "$1" != "$2" && "$1" != "$3" ]] \
        && _gitc merge-base --is-ancestor "$2" "$1" 2>/dev/null \
        && _gitc merge-base --is-ancestor "$1" "$3" 2>/dev/null \
        && _on_first_parent_line _gitc "$1" "refs/remotes/origin/${DEFAULT_BRANCH}"
}

# _apply_update_stop <head>: point UPD_TARGET at the oldest stop between HEAD and it, if any, and
# keep the release it would have been in UPD_FINAL. A checkout with no commit has no stop to take.
_apply_update_stop() {
    local _head="$1" _s="" _stop=""
    UPD_STOP=""; UPD_FINAL=""
    # main only: the stops are main's releases, signed for main. A tracked test branch is offered its
    # tip by the panel (system_ops), and a main stop has no signature for that branch to pass.
    [[ "${DEFAULT_BRANCH}" = "${TRUSTED_BRANCH:-main}" ]] || return 0
    [[ -n "${_head}" && -n "${UPD_TARGET}" ]] || return 0
    while IFS= read -r _s; do
        _stop_applies "${_s}" "${_head}" "${UPD_TARGET}" || continue
        if [[ -z "${_stop}" ]] || _gitc merge-base --is-ancestor "${_s}" "${_stop}" 2>/dev/null; then
            _stop="${_s}"
        fi
    done < <(_stop_ids "${UPD_TARGET}")
    [[ -n "${_stop}" ]] || return 0
    UPD_FINAL="${UPD_TARGET}"; UPD_STOP="${_stop}"; UPD_TARGET="${_stop}"
}

# _signed_then_stop <head>: _hold_unless_signed for the target, then the stop, then the stop's own
# signature. The target is checked FIRST: its list decides which commit is installed, so a list in a
# commit not signed with the release key is never read (it could name an older, superseded release).
# A stop that is not signed holds the update like any unsigned target, and is then not reported.
_signed_then_stop() {
    _hold_unless_signed "$1" || return 1
    [[ "${UPD_WHY}" = "tip" || "${UPD_WHY}" = "pin" ]] || return 0
    _apply_update_stop "$1"
    [[ -n "${UPD_STOP}" ]] || return 0
    _hold_unless_signed "$1" || return 1
    [[ "${UPD_WHY}" != "hold" ]] || { UPD_STOP=""; UPD_FINAL=""; }
}

# Which commit an update moves this checkout TO, once the branch has been fetched into
# refs/remotes/origin/<branch>. resolve_update_target asks it whether there is anything to do, and
# fetch_code asks it again to do it: ONE decision. It used to be two copies, and fetch_code's had
# lost the "never backwards" rule, so a current checkout sent down the full update path (a stale
# venv does that) with an older pin was reset back to the pin after all.
#
# Sets UPD_TARGET (a full commit id), UPD_WHY and UPD_PIN (the pin as a full id, when it is used):
#   tip   no pin was given: the branch's tip;
#   pin   PANEL_UPDATE_REF — the newest CI-verified commit, which can be below the tip while newer
#         commits are still being checked — honoured ONLY on the branch's first-parent line, so a
#         bogus value can never check out arbitrary or untracked code;
#   stay  HEAD, which is on the branch and already contains that pin ("never backwards", below);
#   hold  HEAD, which is on the branch, because a pin WAS given and moving to it is not safe:
#         UPD_HOLD says why — "unverified" (the pin is not on the first-parent line here) or
#         "sideways" (it is, but HEAD is neither its ancestor nor its descendant) — and
#         UPD_HOLD_WHY says it in words, for the update's last line (update_noop_line).
# Returns 1, with UPD_TARGET empty and UPD_ERR saying why, when the remote-tracking ref does not
# exist, and when a pin that cannot be verified leaves no commit of the branch to stay at.
_choose_update_target() {
    local _tracking="refs/remotes/origin/${DEFAULT_BRANCH}" _head=""
    UPD_TARGET=""; UPD_WHY=""; UPD_PIN=""; UPD_ERR=""; UPD_HOLD=""; UPD_HOLD_WHY=""
    UPD_STOP=""; UPD_FINAL=""
    if ! _ref_exists _gitc "${_tracking}" \
       || ! UPD_TARGET="$(_gitc rev-parse --verify --quiet "${_tracking}^{commit}" 2>/dev/null)"; then
        UPD_TARGET=""
        UPD_ERR="The fetch left no ${_tracking} to update to."
        return 1
    fi
    UPD_WHY="tip"
    _head="$(_gitc rev-parse --verify --quiet 'HEAD^{commit}' 2>/dev/null)" || _head=""
    if [[ -z "${PANEL_UPDATE_REF:-}" ]]; then
        # Never backwards with no pin either. A branch re-pointed at an OLDER release (a signed
        # one passes the signature check) would otherwise reset this checkout back to it on any
        # run without a pin: a hand run, the lost-key override, a per-user update. A tip this
        # checkout already contains is not an update, so it holds and says why.
        if [[ -n "${_head}" ]] && [[ "${UPD_TARGET}" != "${_head}" ]] \
           && _gitc merge-base --is-ancestor "${UPD_TARGET}" "${_head}" 2>/dev/null; then
            UPD_TARGET="${_head}"; UPD_WHY="hold"; UPD_HOLD="backwards"
            UPD_HOLD_WHY="the tip of ${DEFAULT_BRANCH} is older than this checkout, which already contains it, so moving to it would go backwards"
            return 0
        fi
        _signed_then_stop "${_head}"
        return
    fi
    # The pin is resolved to a full commit id ONCE, and that id is what is checked and what is
    # reset to — a name git has to look up (an abbreviated id is tried as a ref name first) is never
    # checked as one commit and used as another. A value starting with '-' never reaches git.
    case "${PANEL_UPDATE_REF}" in
        -*) ;;
        *) UPD_PIN="$(_gitc rev-parse --verify --quiet "${PANEL_UPDATE_REF}^{commit}" 2>/dev/null)" \
               || UPD_PIN="" ;;
    esac
    if [[ -z "${UPD_PIN}" ]] || ! _on_first_parent_line _gitc "${UPD_PIN}" "${_tracking}"; then
        # A pin that was given and cannot be verified is not "no pin". It used to be treated as
        # one, and the update went to the branch's TIP — the one commit nothing had verified. The
        # deploy of a commit whose CI passed, or the panel's update to one, then installed whatever
        # the tip was by that time: a later push whose CI was still running, or had failed.
        #
        # So the update does not move. A checkout on the branch stays where it is; one that is not
        # (a local commit, or none) stops here, changes nothing, and says why. "On the branch" is
        # ancestry, as in "never backwards" below — HEAD is what the host already runs, not
        # something being verified. A pin fails here when this clone does not have it (a shallow
        # clone's history ends above it), when it is on another branch or the side of a merge, or
        # when a foxtrot push has just taken it off the line (see _on_first_parent_line).
        UPD_PIN=""
        if [[ -n "${_head}" ]] && _gitc merge-base --is-ancestor "${_head}" "${_tracking}" 2>/dev/null; then
            UPD_TARGET="${_head}"; UPD_WHY="hold"; UPD_HOLD="unverified"
            UPD_HOLD_WHY="the pinned commit ${PANEL_UPDATE_REF} could not be verified on ${DEFAULT_BRANCH}"
            return 0
        fi
        UPD_TARGET=""; UPD_WHY=""
        UPD_ERR="The commit this update is pinned to, ${PANEL_UPDATE_REF},
     is not on ${DEFAULT_BRANCH}'s first-parent line here, so it is not verified; and this
     checkout (${_head:-no commit}) is not on ${DEFAULT_BRANCH} to stay at. The update does not
     fall back to ${DEFAULT_BRANCH}'s tip, which nothing verified."
        return 1
    fi
    UPD_TARGET="${UPD_PIN}"; UPD_WHY="pin"
    # Never backwards, and never sideways: a checkout that is itself on the branch moves ONLY
    # forward, to a pin it is an ancestor of. A HEAD that is NOT on the branch (a local commit, or
    # no commit) is still reset to the pin, as it always was.
    #   * Backwards. A pin this checkout already contains is not an update: stay put. The deploy
    #     pins each run to the commit whose CI passed, and those runs do not finish in push order
    #     (a re-run of an old commit's CI deploys it last).
    #   * Sideways. After a foxtrot push (see _on_first_parent_line) a pin can be on the branch's
    #     line and neither contain HEAD nor be contained by it: host at S1, main fast-forwarded to
    #     X, a merge of S1 into another branch's O1, and the pin O1 — one the panel's update check
    #     can offer while X is still in CI. Resetting to it dropped S1 and everything under it that
    #     O1 does not have. The host holds instead, and says so; the next pin that contains it (X,
    #     or anything after) moves it forward.
    #
    # "On the branch" is plain ANCESTRY for HEAD, where the pin needs the first-parent line. HEAD is
    # not being verified here — it is what the host already runs — and the only question is
    # whether the pin would move it backwards or sideways. The first-parent test answered that
    # wrongly after a foxtrot push: a host deployed to main's tip S1, then main fast-forwarded onto
    # a branch that had main merged in, leaves S1 reachable only through that merge's second
    # parent, and a late deploy of an older commit still on the line reset the host BACKWARDS to
    # it. Nor does ancestry keep a HEAD off the line for good (one put on a merged pull request's
    # intermediate commit by hand, say): the next pin newer than HEAD descends from it, so that
    # update moves it forward.
    if [[ -n "${_head}" ]] && _gitc merge-base --is-ancestor "${_head}" "${_tracking}" 2>/dev/null; then
        if _gitc merge-base --is-ancestor "${UPD_PIN}" "${_head}" 2>/dev/null; then
            UPD_TARGET="${_head}"; UPD_WHY="stay"
        elif ! _gitc merge-base --is-ancestor "${_head}" "${UPD_PIN}" 2>/dev/null; then
            UPD_TARGET="${_head}"; UPD_WHY="hold"; UPD_HOLD="sideways"
            UPD_HOLD_WHY="the pinned commit ${UPD_PIN} is on ${DEFAULT_BRANCH} but does not contain this checkout, so moving to it would drop commits the checkout has"
        fi
    fi
    _signed_then_stop "${_head}"
}

# Copy the current checkout into PANEL_DIR (skips venv/data so we never clobber
# secrets), or clone/pull from git when there's no local checkout.
#
# As root it never makes PANEL_DIR and never clones into it: that is an entry in the panel user's home,
# and `git clone` there ran the hooks of whatever folder that user had put in its place meanwhile. A
# fresh root install fetches into its own staging folder (_fresh_fetch).
fetch_code() {
    [[ "$(id -u)" -eq 0 ]] || mkdir -p "${PANEL_DIR}"
    if [[ -n "${SRC}" ]] && [[ "${SRC}" != "${PANEL_DIR}" ]]; then
        # --no-same-owner: as root, tar would otherwise give the copy SRC's owners. A fresh install
        # then chowns it to the panel user anyway; before that, stage_root_source reads the copy
        # directly only when every file in it is root's.
        #
        # The EXTRACTING tar runs as PANEL_DIR's owner when that is not root — an update from the
        # operator's tree onto an install the panel user already owns. As root it wrote through
        # whatever the panel user had left in the destination: a directory there swapped for a
        # link (`panel -> /etc/cron.d`) between tar creating it and writing into it sent root's
        # writes, root-owned, wherever the link pointed. As the owner the kernel refuses anything
        # the panel user could not have written itself. The READING tar stays root's: the
        # operator's tree need not be readable by the panel user.
        local x_as=""
        if [[ "$(id -u)" -eq 0 ]]; then
            local x_owner
            x_owner="$(_r42i_tree_owner)"
            [[ "${x_owner}" != "root" ]] && x_as="sudo -u ${x_owner}"
        fi
        # Marked BEFORE the write, not after fetch_code returns: an extract that fails partway (the
        # disk filling, which the update window's abort names) has already rewritten part of the
        # tree, and the abort then has to put the old code back rather than restart the panel on a
        # mix of both versions. Restoring a tree this did not get to touch is harmless.
        _CODE_FETCHED=1
        tar -C "${SRC}" --exclude=./venv --exclude=./data --exclude='*.pyc' -cf - . \
            | (cd / && ${x_as} tar -C "${PANEL_DIR}" --no-same-owner -xf -)
    elif [[ -d "${PANEL_DIR}/.git" ]]; then
        # The fresh clone below is shallow + single-branch (main only). Widen it so ANY branch is
        # fetchable and give it real history, so switching branches / updating on a branch works.
        _gitc remote set-branches origin '*' 2>/dev/null || true
        _gitc fetch --quiet --prune --unshallow origin 2>/dev/null \
            || _gitc fetch --quiet --prune origin 2>/dev/null \
            || _fetch_branch
        _fetch_release_signatures || true   # a failed fetch is a NO in _update_target_signed
        # Where to is _choose_update_target's call — the same decision resolve_update_target made
        # before the snapshot, on the same (whole) history: the branch tip, a CI-verified pin on
        # the branch's first-parent line, or HEAD itself when it is already past that pin, or when
        # moving to the pin given is not safe. The branch is read by its full name, and only once
        # it is known to exist (see _ref_exists). When there is no safe target it stops, and says
        # why.
        _choose_update_target || die "${UPD_ERR}
     Nothing was reset."
        [[ -z "${UPD_STOP:-}" ]] || echo "  ${UPD_STOP:0:10} is a release no update may skip, so this update installs it first; the next update moves on to ${UPD_FINAL:0:10}"
        case "${UPD_WHY}" in
            pin) echo "  Updating to verified commit ${UPD_TARGET}" ;;
            stay) echo "  Keeping ${UPD_TARGET}: it is on ${DEFAULT_BRANCH} and already contains the verified commit ${UPD_PIN}" ;;
            hold)
                if [[ "${UPD_HOLD}" = "sideways" ]] || [[ "${UPD_HOLD}" = "unsigned" ]] \
                   || [[ "${UPD_HOLD}" = "backwards" ]]; then
                    echo "  Keeping ${UPD_TARGET}: ${UPD_HOLD_WHY}"
                else
                    echo "  Keeping ${UPD_TARGET}: the pinned commit ${PANEL_UPDATE_REF} is not on ${DEFAULT_BRANCH}'s first-parent line here, and the update does not fall back to the unverified tip"
                fi ;;
        esac
        _CODE_FETCHED=1   # before the reset, which rewrites the tree as it goes (see the extract above)
        _gitc reset --hard --quiet "${UPD_TARGET}"
    elif [[ -z "${SRC}" ]]; then
        command -v git >/dev/null 2>&1 || die "git is required to fetch the panel.  apt install -y git"
        if [[ "$(id -u)" -eq 0 ]] && [[ "$(_r42i_tree_owner)" != "root" ]]; then
            die "${PANEL_DIR} has no git checkout to update, and root does not clone into a folder the panel's account
     can replace. Nothing was fetched. To install over it: move ${PANEL_DIR} aside and run this again, or run
     install.sh from a checkout of your own (cd <checkout> && sudo bash install.sh)."
        fi
        # --no-single-branch keeps the clone shallow (fast) but fetches EVERY branch tip, so the
        # panel's branch switcher can see + check out non-main branches without re-fetching history.
        git clone --depth 1 --no-single-branch --branch "${DEFAULT_BRANCH}" "${REPO_URL}" "${PANEL_DIR}"
        _check_fresh_clone_signed
    fi
}

# ── A fresh install as root: fetched where only root can write, then handed over ────────────────
# PANEL_DIR is in the panel user's home, so on a host where that account already exists (a panel whose
# files went missing, or were moved away on purpose) it can swap the folder at any moment. Root used
# to clone there, and build and run the venv there. Now root's part happens in FRESH_STAGE, a 0700
# folder inside the root-owned HELPER_DIR: the clone (or the copy of the operator's source), its
# signature check, and every root-owned piece staged from it (stage_root_source and
# _checkout_is_roots read it there). The panel user itself then unpacks the finished tree into
# PANEL_DIR, and from there on every step in PANEL_DIR runs as that account.
#
# A folder already at PANEL_DIR with code in it is not staged over: it is updated in place as the
# account that owns it, as before (fetch_code). One that is root's (a first install by an older
# installer that stopped halfway) is moved aside, by the panel user, and named.
#
# OWASP: Authorization Cheat Sheet, "Enforce Least Privileges". It has no page for file-swap races in
# an installer; the authority for those is CWE-367 (and CWE-250 for the clone and pip run as root).
FRESH_STAGE=""
_FRESH_MADE=0

# Is there anything in PANEL_DIR besides data/ and venv/? Those two alone (a panel whose code was
# removed, or a port put in data/config.json before the install) are installed around, and kept.
_panel_dir_has_code() {
    [[ -n "$(find -H "${PANEL_DIR}" -mindepth 1 -maxdepth 1 ! -name data ! -name venv -print -quit 2>/dev/null)" ]]
}

_fresh_fetch() {
    local aside
    if [[ "${RUN_AS_ROOT}" -ne 1 ]]; then
        fetch_code; return
    fi
    if _panel_dir_has_code; then
        if [[ -L "${PANEL_DIR}" ]] || [[ "$(stat -c '%u' -- "${PANEL_DIR}" 2>/dev/null)" != "0" ]] \
           || _panel_dir_fixed; then
            fetch_code; return
        fi
        [[ "${SRC}" != "${PANEL_DIR}" ]] || die "This checkout is inside ${PANEL_USER}'s home, where that account can replace it. Move it
     somewhere only root can write (/root, say) and run install.sh from there. Nothing was installed."
        aside="${PANEL_DIR}.unfinished-$(date +%Y%m%d-%H%M%S)"
        (cd / && sudo -u "${PANEL_USER}" mv -T -n -- "${PANEL_DIR}" "${aside}") || true
        ! _panel_dir_has_code \
            || die "Could not move the unfinished install at ${PANEL_DIR} aside. Move it away and run this again."
        warn "An unfinished install was at ${PANEL_DIR}; it is now at ${aside} (delete it when you no longer need it)."
    fi
    rm -rf -- "${HELPER_DIR}"/.fresh.*     # of an install that was killed (this run holds the lock)
    install -d -o root -g root -m 0755 "${HELPER_DIR}" && FRESH_STAGE="$(mktemp -d "${HELPER_DIR}/.fresh.XXXXXX")" \
        || die "Could not create a folder under ${HELPER_DIR} to fetch the panel into. Nothing was installed."
    trap _fresh_abort EXIT
    mkdir -m 0755 -- "${FRESH_STAGE}/tree"
    _fresh_fetch_staged
    _FRESH_MADE=1
    _fresh_hand_over || die "Could not unpack the panel into ${PANEL_DIR} as ${PANEL_USER}."
}

# fetch_code with the staging folder as PANEL_DIR: every function it calls sees this local.
_fresh_fetch_staged() {
    local PANEL_DIR="${FRESH_STAGE}/tree"
    fetch_code; return
}

# Root reads its own staging folder; the panel user makes PANEL_DIR and writes it. Where that account
# cannot make the folder itself (a home root made, an operator's link to an empty root-owned folder,
# each beyond its reach), root makes it and gives it over by descriptor, never by name.
_fresh_hand_over() {
    local dir=""
    if [[ -L "${PANEL_DIR}" ]]; then
        dir="$(_r26a_fixed_target "${PANEL_DIR}")" || dir=""
    elif _panel_dir_fixed; then
        dir="${PANEL_DIR}"
    fi
    if [[ -n "${dir}" ]]; then
        _panel_ids || return 1
        python3 -I - "${dir}" "${_PR_UID}" "$(id -g "${PANEL_USER}")" <<'HAND_OVER_PY' || return 1
import os, sys
try:
    os.mkdir(sys.argv[1], 0o755)
except FileExistsError:
    pass
fd = os.open(sys.argv[1], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
if os.fstat(fd).st_uid == 0:
    os.fchown(fd, int(sys.argv[2]), int(sys.argv[3]))
HAND_OVER_PY
    fi
    (cd / && sudo -u "${PANEL_USER}" mkdir -p -- "${PANEL_DIR}") || return 1
    tar -C "${FRESH_STAGE}/tree" -cf - . \
        | (cd / && sudo -u "${PANEL_USER}" tar -C "${PANEL_DIR}" --no-same-owner -xf -)
}

# Everything root needed from the staging folder is in place.
_fresh_stage_done() {
    [[ -n "${FRESH_STAGE}" ]] || return 0
    trap - EXIT
    rm -rf -- "${FRESH_STAGE}"
    FRESH_STAGE=""
}

# A fresh install that stopped before then: no staging folder left behind, and the tree this run put
# in PANEL_DIR (there was no code there before) is taken out again by the account that owns it, so the
# next run starts as a first install does.
_fresh_abort() {
    local rc=$?
    trap - EXIT
    if [[ "${_FRESH_MADE}" -eq 1 ]]; then
        (cd / && sudo -u "${PANEL_USER}" find -H "${PANEL_DIR}" -mindepth 1 -maxdepth 1 ! -name data \
            -exec rm -rf -- {} +) 2>/dev/null || true
        warn "The install did not finish, so the code it had put in ${PANEL_DIR} was removed (data/ stays). Run it again to retry."
    fi
    rm -rf -- "${FRESH_STAGE:?}" 2>/dev/null || true
    exit "${rc}"
}

# The fresh clone above takes the branch's tip. On a host with no release key yet (a truly fresh
# install) nothing can be checked: that is trust on first use, as with `curl … | bash`, and the
# installer that runs is GitHub's anyway (SECURITY.md says to check the root key file after the
# first update). When this host ALREADY trusts a key — root's copy beside the helper survives a
# lost or deleted checkout — the clone must be a release that key signed, or nothing is installed
# from it. "Trusts a key" is _release_key_file's answer, the same key an update checks against: a
# host that took this version through an older installer has no root copy yet but has the key at
# root's source floor, and testing for the root copy alone installed the tip unchecked there (and
# root then staged its helper from that fresh clone). Only a host with neither is a first install.
_check_fresh_clone_signed() {
    [[ "$(id -u)" -eq 0 ]] || return 0
    local sha="" kd=""
    if [[ ! -f "${HELPER_DIR}/${RELEASE_SIGNERS}" ]]; then
        # No temporary directory to read the floor's key into: checked anyway (fail closed).
        kd="$(mktemp -d 2>/dev/null)" || kd=""
        if [[ -n "${kd}" ]] && ! _release_key_file "${kd}" >/dev/null 2>&1; then
            rm -rf -- "${kd}" 2>/dev/null || true
            return 0
        fi
        [[ -z "${kd}" ]] || rm -rf -- "${kd}" 2>/dev/null || true
    fi
    sha="$(_gitc rev-parse --verify --quiet 'HEAD^{commit}' 2>/dev/null)" || sha=""
    _fetch_release_signatures || true
    _update_target_signed "${sha}" && return 0
    # git clone only writes into an empty directory, so everything in it is this clone.
    rm -rf -- "${PANEL_DIR:?}"
    die "The fresh clone of ${DEFAULT_BRANCH} (${sha:-no commit}) is not a release signed with this host's
     release key (${RELEASE_SIG_WHY}), so nothing was installed from it."
}

# Read-only counterpart to fetch_code: fetch and work out which commit we'd update TO,
# WITHOUT touching the working tree — so the update path can skip the snapshot + restart
# entirely when already current. Sets CURRENT_SHA / TARGET_SHA. Returns 1 when the
# fetch fails (offline / private repo), or when there is no safe target — no remote-tracking ref
# to read, or a pin that cannot be verified and no commit of the branch to stay at (RESOLVE_ERR
# then says which) — so the caller can stop cleanly. The fetch unshallows a shallow clone, so this
# decides on the history fetch_code will decide on (see _fetch_branch_history).
resolve_update_target() {
    CURRENT_SHA=""; TARGET_SHA=""; RESOLVE_ERR=""
    if [[ -n "${SRC}" ]] && [[ "${SRC}" != "${PANEL_DIR}" ]]; then
        return 0   # local-source update: no git comparison, always applies
    fi
    [[ -d "${PANEL_DIR}/.git" ]] || return 0   # not a git checkout: let fetch_code decide
    _fetch_branch_history || return 1
    _fetch_release_signatures || true   # a failed fetch is a NO in _update_target_signed
    CURRENT_SHA="$(_gitc rev-parse HEAD 2>/dev/null)"
    # The same decision fetch_code acts on (see _choose_update_target). One it cannot make is NOT
    # "nothing to update": the caller stops, and says why.
    if ! _choose_update_target; then
        RESOLVE_ERR="${UPD_ERR}"
        return 1
    fi
    # Staying put because moving to the pin is not safe would read as "Already up to date" to the
    # caller. Say why first: this is what the deploy's log and the panel's update log show, and the
    # caller ends on update_noop_line's "Not updated: held at ...".
    if [[ "${UPD_WHY}" = "hold" ]] && [[ "${UPD_HOLD}" = "sideways" ]]; then
        warn "The commit this update is pinned to, ${UPD_PIN}, is on ${DEFAULT_BRANCH}'s first-parent line, but it neither contains this checkout (${UPD_TARGET}) nor is contained by it: ${DEFAULT_BRANCH} was fast-forwarded onto a merge since this checkout was installed."
        warn "This checkout stays at ${UPD_TARGET}: moving to the pin would drop commits it has. An update to a commit that contains it moves it forward."
    elif [[ "${UPD_WHY}" = "hold" ]] && [[ "${UPD_HOLD}" = "backwards" ]]; then
        warn "The update was not installed: ${UPD_HOLD_WHY}."
    elif [[ "${UPD_WHY}" = "hold" ]] && [[ "${UPD_HOLD}" = "unsigned" ]]; then
        warn "The update was not installed: ${UPD_HOLD_WHY}."
        warn "This checkout stays at ${UPD_TARGET}: an update installs only a release signed with the release key."
    elif [[ "${UPD_WHY}" = "hold" ]]; then
        warn "The commit this update is pinned to, ${PANEL_UPDATE_REF}, is not on ${DEFAULT_BRANCH}'s first-parent line here, so it is not verified."
        warn "This checkout stays at ${UPD_TARGET}: the update does not fall back to ${DEFAULT_BRANCH}'s tip, which nothing verified."
    fi
    TARGET_SHA="${UPD_TARGET}"
    return 0
}

# The last line of an update that installed nothing (the caller's no-op branch). A hold is NOT "up
# to date": the pinned commit was not installed, and saying so, with why, is what the deploy's log
# and the panel's update card are read by. The card reads it from data/self-update.log by its
# "Not updated: " start (panel_update_log in panel/ops/system_ops.py), so keep that wording.
update_noop_line() {
    if [[ "${UPD_WHY:-}" = "hold" ]]; then
        warn "Not updated: held at ${TARGET_SHA:0:10}, because ${UPD_HOLD_WHY:-the pinned commit ${PANEL_UPDATE_REF:-} could not be verified on ${DEFAULT_BRANCH}}. The panel was left running."
    else
        ok "Already up to date (version ${FROM_VER}) — no snapshot taken, panel left running."
    fi
}

# A venv belongs to the Python that built it. An in-place release upgrade (22.04 -> 24.04) moves
# /usr/bin/python3 to a new minor version; the venv's python3 is a symlink to it, so it starts the
# new interpreter, which finds none of the packages (they were installed for the old one), and the
# service dies on `import eventlet`. So: the version pyvenv.cfg records against the version the
# venv's OWN python3 now resolves to (/usr/bin/python3 -> python3.12). Not against PATH's
# python3 — a venv built from pyenv or conda is fine, whatever sudo's PATH finds. Both are READ,
# never run: on the update path the venv is the panel user's, and executing it here would be the
# panel choosing what root runs. No venv or no readable cfg: nothing counts as stale.
_venv_python() {
    sed -n 's/^version\(_info\)\{0,1\}[[:space:]]*=[[:space:]]*\([0-9][0-9]*\.[0-9][0-9]*\).*/\2/p' \
        "${PANEL_DIR}/venv/pyvenv.cfg" 2>/dev/null | head -n 1 || true   # no cfg: sed's 2, under pipefail
}
_venv_link_python() {
    readlink -f "${PANEL_DIR}/venv/bin/python3" 2>/dev/null \
        | sed -n 's|.*/python\([0-9][0-9]*\.[0-9][0-9]*\)$|\1|p' || true
}
VENV_STALE_WHY=""
_venv_stale() {
    local built runs
    VENV_STALE_WHY=""
    built="$(_venv_python)"
    [[ -n "${built}" ]] || return 1
    if [[ ! -e "${PANEL_DIR}/venv/bin/python3" ]]; then
        VENV_STALE_WHY="the venv was built for Python ${built}, and that interpreter is gone"
        return 0
    fi
    runs="$(_venv_link_python)"
    { [[ -n "${runs}" ]] && [[ "${built}" != "${runs}" ]]; } || return 1
    VENV_STALE_WHY="the venv was built for Python ${built}, and its python3 is now ${runs}"
}

# pip runs setup.py and wheel hooks, so "install the dependencies" is "execute code from
# requirements.txt". On the UPDATE path both the pip binary and that file belong to the panel
# user, and the update runs as root — so this was the panel choosing what root executes. Drop to
# the owner when there is an owner to drop to: the venv is theirs anyway, and a root-built one
# leaves root-owned files the service then cannot rewrite.
#
# Root itself runs pip only where the tree is root's and nobody but root can swap it
# (_r42i_tree_owner). Everywhere else it is the panel user, whoever PANEL_DIR reads as belonging to.
install_deps() {
    local as_owner="" clear="" boot_txt req_txt
    boot_txt="$(panel_file requirements-bootstrap.txt)"; req_txt="$(panel_file requirements.txt)"
    if [[ "$(id -u)" -eq 0 ]] && [[ -n "${PANEL_USER:-}" ]] && [[ "${PANEL_USER}" != "root" ]] \
       && [[ "$(_r42i_tree_owner)" != "root" ]]; then
        as_owner="sudo -u ${PANEL_USER}"
    fi
    if _venv_stale; then
        warn "${VENV_STALE_WHY^} (an OS release upgrade?). Rebuilding it."
        clear="--clear"
    fi
    (cd / && ${as_owner} python3 -I -m venv ${clear:+"${clear}"} "${PANEL_DIR}/venv")   # see _venv_works
    # pip itself, from its hash-locked lockfile (requirements-bootstrap.in says why). This was
    # `pip install --upgrade pip`: whatever PyPI served, unhashed. `--require-hashes` is safe to
    # pass here, unlike on requirements.txt below, because every commit that has this file has it
    # hashed. A commit WITHOUT it — an update pinned to an older commit, or the rollback putting
    # one back — keeps the pip the venv already has, which installs requirements.txt as well
    # (22.04's own 22.0.2 does), rather than falling back to an unpinned upgrade.
    if [[ -f "${boot_txt}" ]]; then
        ${as_owner} "${PANEL_DIR}/venv/bin/pip" install --quiet --require-hashes --only-binary :all: \
            -r "${boot_txt}"
    else
        info "  (this version has no requirements-bootstrap.txt: keeping the venv's own pip)"
    fi
    # No --require-hashes: pip turns hash checking on by itself whenever a requirement carries a
    # hash, and an older pinned commit's requirements.txt may carry none (requirements.in).
    if ! grep -q -- '--unsafe-package=dnspython' "${req_txt}"; then
        # An older commit (a pinned update, or the rollback putting one back): it pins dnspython
        # and its app.py still resolves names through eventlet's greendns, which needs it.
        ${as_owner} "${PANEL_DIR}/venv/bin/pip" install --quiet -r "${req_txt}"
        return 0
    fi
    # --no-deps: the file is the whole closure apart from the packages its header leaves out by name
    # (--unsafe-package), which other packages' metadata still names and the panel never imports
    # (requirements.in says why, for each). Without it pip fetches them anyway.
    ${as_owner} "${PANEL_DIR}/venv/bin/pip" install --quiet --no-deps -r "${req_txt}"
    # A venv from before keeps what it was given then. Nothing imports those now; take them out, so
    # no advisory against them applies to this host. One pip run for the lot; "Skipping ... not
    # installed" exits 0, so it is idempotent.
    local -a left_out=()
    mapfile -t left_out < <(_lock_left_out "${req_txt}")
    if [[ "${#left_out[@]}" -gt 0 ]]; then
        ${as_owner} "${PANEL_DIR}/venv/bin/pip" uninstall --quiet --yes "${left_out[@]}" >/dev/null 2>&1 \
            || warn "Could not remove ${left_out[*]} from ${PANEL_DIR}/venv (the panel does not use them)."
    fi
    _pip_check_deps "${PANEL_DIR}/venv/bin/pip"
}

# The names a pip-compile lockfile's header leaves out on purpose (--unsafe-package), one per line.
# Only from comment lines, and only names pip itself could spell, so nothing else reaches pip's argv.
# Never fails: install_deps runs under `set -e`.
_lock_left_out() {
    { grep -E '^#' -- "$1" 2>/dev/null || true; } \
        | { grep -oE -- '--unsafe-package[= ][A-Za-z0-9._-]+' || true; } \
        | sed -E 's/^--unsafe-package[= ]//' | sort -u
}

# `pip check` over a venv installed --no-deps, which turns off pip's own check that the file is the
# whole closure. The reports allowed are the requirements requirements.txt leaves out, each as
# `requirer:package` below and only from that requirer (requirements.in says why each is left out);
# any other is printed and fails. wsproto and h11 are left out too, but only simple-websocket wants
# them, and pip check reads only installed packages' requirements. The arguments are the pip command
# to run (the venv's pip, or `python -m pip` in CI, which runs this same function), as
# install_deps's ${as_owner} when it is set (bash scoping: the caller's local).
_pip_check_deps() {
    local out bad pair allowed=""
    for pair in eventlet:dnspython paramiko:invoke python-engineio:simple-websocket cffi:pycparser; do
        allowed+="${pair%%:*} [^ ]+ requires ${pair#*:}, which is not installed\\.|"
    done
    # --no-cache-dir: over a home its account cannot write (one root made), pip warns about its cache,
    # and that warning read as a missing package.
    out="$(${as_owner:-} "$@" check --no-cache-dir 2>&1)" || true
    bad="$(printf '%s\n' "${out}" | grep -vxE "No broken requirements found\\.|${allowed}" || true)"
    [[ -z "${bad}" ]] && return 0
    printf 'pip check: the panel venv is missing or mismatching what it needs:\n%s\n' "${bad}" >&2
    return 1
}

# What decides whether an update reinstalls dependencies: requirements.txt, and pip's own lockfile
# beside it when there is one, so a Dependabot bump of pip alone reaches the hosts too. Empty when
# requirements.txt is missing (the caller then installs). Never fails: it runs under `set -e`,
# where a failed pipe in an assignment would end the update.
_deps_digest() {
    local f out=""
    [[ -f "$(panel_file requirements.txt)" ]] || return 0
    for f in requirements.txt requirements-bootstrap.txt; do
        if [[ -f "$(panel_file "${f}")" ]]; then
            out="${out}$(sha256sum "$(panel_file "${f}")" 2>/dev/null | awk '{print $1}' || true) "
        fi
    done
    printf '%s\n' "${out}"
}

# Node.js + npm + jq, for gamedig and the panel's game-server player queries (player count/list,
# the empty-only restart, and the moderation Players panel). Installed on the panel HOST so game
# servers running here can be queried; remote hosts get it from the add-remote bootstrap. 22.04's
# own nodejs is too old for gamedig (needs Node >=18), so that one takes NodeSource's. gamedig
# itself is install_gamedig's, from the pinned lockfile, after install_root_tools.
# Fully idempotent + best-effort — a failure here must never break the install; player queries
# simply stay unavailable until it's sorted.

# NodeSource's apt repository, configured HERE rather than by running their setup script. That
# script (setup_lts.x) was downloaded and executed as root with nothing checked: whoever could
# serve that one URL — a compromised web host, or anything able to alter the fetch — ran code as
# root on every host installing Node. What the script does is small and fixed (fetch the signing
# key, write a deb822 source and an apt pin), so it is done here, and the one thing fetched — the
# signing key — must be exactly the key below, by fingerprint, before apt is told to trust it.
# Packages are then verified by apt against that key, not against whatever a URL served.
# Bump NODESOURCE_NODE_MAJOR deliberately (setup_lts.x chose 24.x when this was written); the
# fingerprint is NodeSource's published repository key and changes only if they rotate it.
NODESOURCE_KEY_FPR="6F71F525282841EEDAF851B42F59B5F99B1BE0B4"
NODESOURCE_NODE_MAJOR="24"
NODESOURCE_KEY_URL="https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key"
NODESOURCE_KEYRING="/usr/share/keyrings/nodesource.gpg"
NODESOURCE_SOURCES="/etc/apt/sources.list.d/nodesource.sources"
NODESOURCE_PREFS="/etc/apt/preferences.d/nodejs"

# 0 if the ASCII-armored key file $1 holds exactly ONE primary key and it is NODESOURCE_KEY_FPR.
# One, not "includes": a file carrying the real key plus a second one would have apt trust both.
nodesource_key_ok() {
    command -v gpg >/dev/null 2>&1 || return 1
    local gh listing
    gh="$(mktemp -d 2>/dev/null)" || return 1
    listing="$(GNUPGHOME="${gh}" gpg --batch --with-colons --show-keys "$1" 2>/dev/null || true)"
    rm -rf "${gh}"
    [[ "$(printf '%s\n' "${listing}" | awk -F: '$1=="pub"{n++} END{print n+0}')" = "1" ]] || return 1
    [[ "$(printf '%s\n' "${listing}" | awk -F: '$1=="fpr"{print $10; exit}')" = "${NODESOURCE_KEY_FPR}" ]]
}

# Configure NodeSource's repository with the pinned key. $1 is the sudo prefix ("" or "sudo").
# 0 once the source is written and apt has read it; 1, having trusted nothing, otherwise.
nodesource_setup() {
    local S="$1" arch key gh rc=1
    arch="$(dpkg --print-architecture 2>/dev/null || true)"
    case "${arch}" in amd64|arm64) ;; *) return 1 ;; esac   # the only two NodeSource builds
    command -v gpg >/dev/null 2>&1 || _r30a_apt_ni "${S}" install -y gnupg >/dev/null 2>&1 || true
    key="$(mktemp 2>/dev/null)" || return 1
    # The dearmored key goes INSIDE this private directory: a name beside the mktemp file in /tmp
    # ("${key}.gpg") could be planted first as a link that gpg, run as root, writes through.
    gh="$(mktemp -d 2>/dev/null)" || { rm -f "${key}"; return 1; }
    if curl --proto '=https' -fsSL --connect-timeout 15 --max-time 60 "${NODESOURCE_KEY_URL}" -o "${key}" 2>/dev/null \
        && nodesource_key_ok "${key}" \
        && GNUPGHOME="${gh}" gpg --batch --yes --dearmor -o "${gh}/key.gpg" "${key}" 2>/dev/null \
        && ${S} install -d -m 0755 "$(dirname "${NODESOURCE_KEYRING}")" 2>/dev/null \
        && ${S} install -m 0644 "${gh}/key.gpg" "${NODESOURCE_KEYRING}" 2>/dev/null; then
        # The one-line nodesource.list an older setup script wrote would name the same repo twice.
        ${S} rm -f "$(dirname "${NODESOURCE_SOURCES}")/nodesource.list" 2>/dev/null || true
        if printf 'Types: deb\nURIs: https://deb.nodesource.com/node_%s.x\nSuites: nodistro\nComponents: main\nArchitectures: %s\nSigned-By: %s\n' \
                "${NODESOURCE_NODE_MAJOR}" "${arch}" "${NODESOURCE_KEYRING}" \
                | ${S} tee "${NODESOURCE_SOURCES}" >/dev/null 2>&1 \
            && printf 'Package: nodejs\nPin: origin deb.nodesource.com\nPin-Priority: 600\n' \
                | ${S} tee "${NODESOURCE_PREFS}" >/dev/null 2>&1 \
            && _r30a_apt_ni "${S}" update >/dev/null 2>&1; then
            rc=0
        fi
    fi
    rm -rf "${key}" "${gh}"
    return "${rc}"
}

ensure_nodejs() {
    command -v apt-get >/dev/null 2>&1 || return 0
    # Every command below is guarded so it returns 0 — the script runs under `set -euo pipefail`,
    # so an unguarded failure here (e.g. a missing `node`) would abort the whole install.
    local S=""
    [[ "$(id -u)" -eq 0 ]] || S="sudo"
    if ! command -v jq >/dev/null 2>&1 || ! command -v curl >/dev/null 2>&1; then
        _r30a_apt_ni "${S}" install -y jq curl >/dev/null 2>&1 || true
    fi
    # pigz (parallel gzip) makes the update snapshot ~3.5x faster on a multi-core host — tiny, optional.
    command -v pigz >/dev/null 2>&1 || _r30a_apt_ni "${S}" install -y pigz >/dev/null 2>&1 || true
    # Read Node's major version ONLY if node exists: `node -v` on a host without node fails the pipe
    # under `set -o pipefail`, which would kill install.sh. Absent/unparseable => 0 => (re)install.
    # Each read goes through 10# once: [[ -lt ]] below reads its operands as arithmetic, where a
    # leading zero means octal ("08" is an error, "010" is 8). These digits come from another
    # program's output, so they are read in base 10, as `[` read them.
    local nmaj=0
    if command -v node >/dev/null 2>&1; then
        nmaj="$(node -v 2>/dev/null | grep -oE '[0-9]+' | head -1 || true)"
        nmaj="$((10#${nmaj:-0}))"
    fi
    # Prefer the distro's own nodejs when it is new enough. NodeSource publishes ONE repo per
    # distro codename, so in the weeks after a new LTS lands that codename can be missing — which
    # is exactly when people are installing onto it. Ubuntu 24.04 ships Node 18 and 26.04 ships
    # newer still, so on a current release this needs no third-party repo at all. 22.04 ships
    # Node 12, which is why the NodeSource fallback below stays.
    if [[ "${nmaj:-0}" -lt 18 ]] 2>/dev/null; then
        local cand=0
        # In C: apt translates the "Candidate:" label (German "Installationskandidat:"), so on a
        # non-English host the distro's nodejs was never seen and NodeSource's repo went on anyway.
        cand="$(LC_ALL=C.UTF-8 LANGUAGE='' apt-cache policy nodejs 2>/dev/null | awk '/Candidate:/{print $2}' \
                | grep -oE '^[0-9]+' | head -1 || true)"
        cand="$((10#${cand:-0}))"
        if [[ "${cand:-0}" -ge 18 ]] 2>/dev/null; then
            info "Installing Node.js ${cand} from the distro (gamedig needs it for player queries)…"
            _r30a_apt_ni "${S}" install -y nodejs >/dev/null 2>&1 || true
            if command -v node >/dev/null 2>&1; then
                nmaj="$(node -v 2>/dev/null | grep -oE '[0-9]+' | head -1 || true)"
                nmaj="$((10#${nmaj:-0}))"
            fi
        fi
    fi
    if [[ "${nmaj:-0}" -lt 18 ]] 2>/dev/null; then
        info "Installing Node.js ${NODESOURCE_NODE_MAJOR} from NodeSource (gamedig needs it for player queries)…"
        # NodeSource's repository with its signing key pinned by fingerprint — see nodesource_setup.
        # Their setup script is no longer downloaded and run as root.
        if nodesource_setup "${S}"; then
            _r30a_apt_ni "${S}" install -y nodejs >/dev/null 2>&1 \
                || warn "Node.js install failed — player queries stay unavailable until installed."
        else
            warn "NodeSource's repository could not be set up with its pinned signing key — Node.js was not installed, and player queries stay unavailable until Node.js 18+ is."
        fi
    fi
    # The distro's nodejs ships WITHOUT npm (NodeSource's bundles it), and gamedig is installed
    # with npm, so every host that took the distro path above -- 24.04 and 26.04 -- ended with node
    # and no gamedig, silently. Also reached on an update, for a host installed that way already.
    if [[ "${nmaj:-0}" -ge 18 ]] 2>/dev/null && ! command -v npm >/dev/null 2>&1; then
        info "Installing npm (gamedig is installed with it)…"
        _r30a_apt_ni "${S}" install -y npm >/dev/null 2>&1 \
            || warn "npm install failed — player queries stay unavailable until npm is installed."
    fi
    # The weekly cron that re-runs install-gamedig.sh (install_gamedig places it). It fetches
    # nothing while the lockfile's tree is in place and working: a repair job, not an updater, so
    # root no longer installs whatever the registry serves on a Sunday. Written here, on every run
    # and whatever the origin, because what it replaces is the old `npm install -g gamedig@5` line;
    # `[ -x … ]` makes it a no-op until the script is there. Byte-identical to the helper's
    # NODE_TOOLS_CRON_BODY and hosts.py's (a unit gate).
    local cf="/etc/cron.d/lgsm-node-tools"
    if printf '%s\n' \
        '# LinuxGSM Panel - keep gamedig installed from its pinned lockfile (managed by the panel).' \
        'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin' \
        '30 4 * * 0 root [ -x /usr/local/lib/linuxgsm-panel/gamedig/install-gamedig.sh ] && /usr/local/lib/linuxgsm-panel/gamedig/install-gamedig.sh >/var/log/lgsm-node-tools.log 2>&1' \
        | ${S} tee "${cf}" >/dev/null 2>&1; then
        ${S} chmod 644 "${cf}" 2>/dev/null || true
    fi
    return 0
}

# fail2ban on the panel HOST, so the panel-login brute-force jail (which the panel configures and
# self-heals on startup) has something to bind to. Best-effort + idempotent — a failure here just
# means the jail stays off until fail2ban is installed; it must NEVER abort the install (the script
# runs under set -euo pipefail), so every command is guarded.
ensure_fail2ban() {
    command -v apt-get >/dev/null 2>&1 || return 0
    if command -v fail2ban-client >/dev/null 2>&1; then
        ok "fail2ban present (panel-login brute-force protection)"
        return 0
    fi
    local S=""
    [[ "$(id -u)" -eq 0 ]] || S="sudo"
    info "Installing fail2ban (brute-force protection for the panel login)…"
    _r30a_apt_ni "${S}" install -y fail2ban >/dev/null 2>&1 \
        || warn "fail2ban install failed — panel-login brute-force protection stays off until it's installed."
    return 0
}

# Run the panel (and its own bursts: page-load probes, file and backup reads) at LOW CPU/IO
# priority so it yields to the game servers under contention — important on a 1-core VPS. Every
# child inherits Nice/IO priority, and every process the unit starts sits under its CPUWeight, so
# this holds for game servers only because none of them runs here: LinuxGSM's own cron starts them
# in cron.service, and the panel's helper starts each in a transient scope of its own (beside
# cron.service in system.slice) at the game priority — a scope cannot carry Nice=, so the helper
# sets it. Written as a systemd DROP-IN, so it stays the panel's own tuning whatever the main unit
# says.
ensure_service_tuning() {
    local dir
    if [[ "${RUN_AS_ROOT}" -eq 1 ]]; then
        dir="/etc/systemd/system/linuxgsm-panel.service.d"
    else
        dir="${HOME}/.config/systemd/user/linuxgsm-panel.service.d"
    fi
    mkdir -p "${dir}"
    cat > "${dir}/priority.conf" <<'PRIOEOF'
[Service]
Nice=10
CPUWeight=30
IOSchedulingClass=best-effort
IOSchedulingPriority=6
PRIOEOF
    svc daemon-reload || true
}

# The panel's systemd unit. Written by a fresh install AND refreshed by every update: what an
# install puts on a host is what an update keeps current. It used to be written on a fresh install
# only, so a host kept whatever unit it was first given, and any change to the text below would
# never have reached an existing install. Two unit layouts: a system service run as PANEL_USER
# (root installs) and a systemd --user service (per-user installs).
# LimitNOFILE (both layouts) bounds the descriptors the web server's connections can take
# (panel/core/wsgi_serve.py); an update rewrites the unit, so existing installs get it too.
render_service_unit() {
    if [[ "${RUN_AS_ROOT}" -eq 1 ]]; then
        cat <<SERVICEEOF
[Unit]
Description=LinuxGSM Game Server Admin Panel
After=network-online.target
Wants=network-online.target
# Keep auto-restarting no matter how many times it has crashed — a self-healing
# appliance should keep trying to recover rather than give up and stay down.
StartLimitIntervalSec=0

[Service]
Type=simple
User=${PANEL_USER}
WorkingDirectory=${PANEL_DIR}
ExecStart=${PANEL_DIR}/venv/bin/python $(panel_file app.py)
Restart=always
RestartSec=5
Environment=PYTHONUNBUFFERED=1
# Descriptors: the web server holds at most 1,024 connections (eventlet's pool), so this leaves the
# panel's own work (SSH, consoles, the database) room however many are open. Without it the
# soft limit was 1,024 for everything, and idle connections alone could use it up.
LimitNOFILE=8192

[Install]
WantedBy=multi-user.target
SERVICEEOF
    else
        cat <<SERVICEEOF
[Unit]
Description=LinuxGSM Game Server Admin Panel
After=network-online.target
Wants=network-online.target
# Keep auto-restarting no matter how many times it has crashed — a self-healing
# appliance should keep trying to recover rather than give up and stay down.
StartLimitIntervalSec=0

[Service]
Type=simple
WorkingDirectory=${PANEL_DIR}
ExecStart=${PANEL_DIR}/venv/bin/python $(panel_file app.py)
Restart=always
RestartSec=5
Environment=PYTHONUNBUFFERED=1
# Descriptors: the web server holds at most 1,024 connections (eventlet's pool), so this leaves the
# panel's own work (SSH, consoles, the database) room however many are open. Without it the
# soft limit was 1,024 for everything, and idle connections alone could use it up.
LimitNOFILE=8192

[Install]
WantedBy=default.target
SERVICEEOF
    fi
}

# Write UNIT_FILE when its text differs from render_service_unit's (or it is missing), and leave it
# untouched when it is the same, so an update with no unit change does not rewrite it. Written to a
# temporary file beside it and renamed over it: systemd never reads half a unit. UNIT_CHANGED says
# whether it wrote. A write that fails is a warning, not a stop: the unit already in place is intact
# and the service keeps running on it.
ensure_service_unit() {
    UNIT_CHANGED=0
    local tmp
    mkdir -p "$(dirname "${UNIT_FILE}")" || { warn "Could not create $(dirname "${UNIT_FILE}")."; return 0; }
    tmp="$(mktemp "${UNIT_FILE}.XXXXXX")" || { warn "Could not refresh ${UNIT_FILE}."; return 0; }
    if ! render_service_unit > "${tmp}"; then
        rm -f "${tmp}"; warn "Could not refresh ${UNIT_FILE}."; return 0
    fi
    if [[ -f "${UNIT_FILE}" ]] && cmp -s "${tmp}" "${UNIT_FILE}"; then
        rm -f "${tmp}"; return 0
    fi
    chmod 0644 "${tmp}" 2>/dev/null || true
    if mv -f "${tmp}" "${UNIT_FILE}"; then
        UNIT_CHANGED=1
    else
        rm -f "${tmp}"; warn "Could not refresh ${UNIT_FILE}; the service keeps its current unit."
    fi
    return 0
}

# The update's own copy of the unit as it was before ensure_service_unit touched it, put back by a
# rollback so the restored code runs under the unit it shipped with. Byte-exact: the trailing "x"
# keeps $(…) from eating the file's final newlines.
snapshot_service_unit() {
    _UNIT_BEFORE=""
    if [[ -f "${UNIT_FILE}" ]]; then
        _UNIT_BEFORE="$(cat "${UNIT_FILE}" 2>/dev/null; printf x)"
        _UNIT_BEFORE="${_UNIT_BEFORE%x}"
    fi
}

restore_service_unit() {
    [[ "${UNIT_CHANGED:-0}" -eq 1 && -n "${_UNIT_BEFORE:-}" ]] || return 0
    if printf '%s' "${_UNIT_BEFORE}" > "${UNIT_FILE}.rollback" \
            && chmod 0644 "${UNIT_FILE}.rollback" && mv -f "${UNIT_FILE}.rollback" "${UNIT_FILE}"; then
        UNIT_CHANGED=0
    else
        rm -f "${UNIT_FILE}.rollback"; warn "Could not put the previous ${UNIT_FILE} back."
    fi
    return 0
}

# Is link $1 one the operator made: root's, or the running account's own ($2, its uid)? On a root
# run the two are the same test, so the panel user's link is never followed. Root's only under its
# one name: a HARD link to a root-owned symlink is a symlink entry with root as its owner, and with
# fs.protected_hardlinks=0 the panel user can make one in its home (the helper's
# _r26a_link_root_made has the same rule). The running account's own link needs no such test.
_r26a_link_trusted() {
    local _o _u _n
    _o="$(stat -c '%u %h' -- "$1" 2>/dev/null)" || return 1
    read -r _u _n <<< "${_o}"
    if [[ "${_u}" = "0" ]]; then
        [[ "${_n}" = "1" ]]
    else
        [[ "${_u}" = "$2" ]]
    fi
}

# The directory root-made link $1 names, printed only when the panel user can never make that path
# lead anywhere else: the link's own target (not the resolved chain), absolute or relative to the
# link's directory, with no `.`/`..`, no link at any depth, and every directory above the target
# beyond the panel user's reach (so the target itself cannot be renamed or replaced). Fails closed,
# without _panel_ids, too.
_r26a_fixed_target() {
    local t p part
    local -a parts
    _panel_ids || return 1
    t="$(readlink -- "$1" 2>/dev/null)" && [[ -n "${t}" ]] || return 1
    [[ "${t}" = /* ]] || t="$(dirname -- "$1")/${t}"
    p=""
    IFS=/ read -ra parts <<< "${t#/}"
    for part in "${parts[@]}"; do
        case "${part}" in ""|.|..) return 1 ;; esac
        [[ -z "${p}" ]] || _panel_cannot_write "${p}" || return 1
        p="${p}/${part}"
        [[ ! -L "${p}" ]] && [[ -d "${p}" ]] || return 1
    done
    _panel_cannot_write / && [[ -n "${p}" ]] || return 1
    printf '%s\n' "${p}"
}

# Prune old update snapshots in data/.backups, keeping the newest KEEP_BACKUPS. This runs as ROOT
# over a directory the panel user owns, so:
#  - it touches only names in the STAMP shape this script creates, and never through word
#    splitting: `ls | xargs rm -rf` split each name on whitespace, and a snapshot the panel named
#    "x /etc" had root delete /etc. STAMP sorts chronologically as text, so newest-first is a
#    reverse glob order, not mtimes the owner can set.
#  - it never reaches them through a link. The panel user can turn data/ or data/.backups into a
#    link at any time (a crontab of its own survives the service stop), and a glob through that
#    link lists the TARGET's entries: root then `rm -rf`ed stamp-named directories anywhere it can
#    reach, an operator's own `date +%Y%m%d-%H%M%S` backups among them. So the prune works from
#    INSIDE the directory: `cd -P`, then the physical path must be PANEL_DIR's own data/.backups
#    (a data/ that is a link, even a deliberate one, is refused, with a warning: the snapshots are
#    then kept, which loses nothing). Once inside, every name is relative to that directory, which
#    swapping the path afterwards cannot move us out of; an entry swapped for a link after its
#    check is removed as a link (rm does not follow a link it is named), and rm -rf follows no link
#    inside what it removes. A subshell, so the cd never outlives it.
# Not as the tree's owner (TREE_SUDO), as the snapshot steps are: snapshots made before TREE_SUDO
# existed are root's, and the owner could never remove them.
CRON_SPOOL="/var/spool/cron/crontabs"
# Remove the crontabs of game accounts that no longer exist, when every job in one is the panel's own.
#
# Uninstalling a server now removes its account's crontab before the account (the helper's
# crontab-remove), but uninstalls from before that left /var/spool/cron/crontabs/<name> behind:
# cron logs "ORPHAN (no passwd entry)" for each every time it reads the spool, and the file keeps
# a uid the next useradd may hand to another account. A file is removed only when its name is no
# account, it is a plain file, and every job in it is one the panel writes for that same account:
# its LinuxGSM lines (`cd /home/<name> && ./<script> monitor`, the older `/home/<name>/<script>
# update`, ...), any line through its run recorder (/home/<name>/.lgsm-cron/) and its daily-restart
# flag (/home/<name>/.restart-pending). Anything else in the file (a job someone wrote by hand)
# keeps the whole file where it is. crontab(1)'s own temporary files (tmp.*) are never touched.
# Root only (the spool is root's); the spool is opened without following a link, and every entry
# is read and removed through that open directory. Never fails the run.
ensure_no_orphan_crontabs() {
    [[ "$(id -u)" -eq 0 ]] && [[ -d "${CRON_SPOOL}" ]] || return 0
    local gone rc=0
    gone="$(python3 -I - "${CRON_SPOOL}" 2>/dev/null <<'ORPHAN_CRON_PY'
import os, pwd, re, stat, sys
NAME = re.compile(r"[a-z_][a-z0-9_.-]{0,31}")
CMDS = "monitor|mods-update|update|update-lgsm|m|u|ul|mu"
REDIRECT = r"(?: *>+ */dev/null(?: +2>&1)?)?"


def panel_job(line, user):
    """Whether the crontab entry `line` is one the panel writes for `user`."""
    parts = line.split(None, 1) if line.startswith("@") else line.split(None, 5)
    if len(parts) < (2 if line.startswith("@") else 6):
        return False
    cmd, u = parts[-1].strip(), re.escape(user)
    if "/home/%s/.lgsm-cron/" % user in cmd or "/home/%s/.restart-pending" % user in cmd:
        return True
    lgsm = r"(?:/home/%s/[\w.-]+|cd /home/%s/? *(?:&&|;) *\./[\w.-]+) (?:%s)%s" % (u, u, CMDS, REDIRECT)
    return re.fullmatch(lgsm, cmd) is not None


spool = os.open(sys.argv[1], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
for name in sorted(os.listdir(spool)):
    if not NAME.fullmatch(name) or name.startswith("tmp."):
        continue
    try:
        pwd.getpwnam(name)
        continue
    except KeyError:
        pass
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=spool)
        with os.fdopen(fd, "rb") as fh:
            if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                continue
            text = fh.read(65537).decode("utf-8", "replace")
    except OSError:
        continue
    jobs = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
    if len(text) > 65536 or not jobs or not all(panel_job(ln, name) for ln in jobs):
        continue
    try:
        os.unlink(name, dir_fd=spool)
        print(name)
    except OSError:
        continue
ORPHAN_CRON_PY
)" || rc=$?
    [[ "${rc}" -eq 0 ]] || warn "The crontabs of removed game accounts were not checked."
    [[ -z "${gone}" ]] || ok "Removed the crontabs left by uninstalled game servers: $(tr '\n' ' ' <<< "${gone}")"
    return 0
}

_r22a_prune_snapshots() {
    local _want _rootlink=0 _me
    _me="$(id -u)"
    # PANEL_DIR itself first. It is an entry in the panel user's home, so that user can rename it
    # and put a link in its place; `cd -P` below then resolves BOTH sides of the check through the
    # link, they agree, and root prunes stamp-named directories under whatever <target>/data/.backups
    # the link names. A link the operator made (they moved the install) is still followed: root's,
    # or on a per-user install the running account's own. There the run IS the panel's account, so
    # there is no boundary to keep, and refusing its own link left every update's snapshot (the
    # whole database each time) in place forever.
    if [[ -L "${PANEL_DIR}" ]] && ! _r26a_link_trusted "${PANEL_DIR}" "${_me}"; then
        warn "Old update snapshots not pruned: ${PANEL_DIR} is a link."
        return 0
    fi
    # And the expected path is built WITHOUT going through PANEL_DIR, which the check above cannot
    # pin: the panel user (its crontab survives the service stop) can swap it for a link between
    # that check and any later use, and a `cd -P` through PANEL_DIR for both sides then agreed again.
    # So: PANEL_DIR's parent resolved (the user's home, an entry root owns in /home) plus its own
    # name, which a link swapped in there can never match. A link root made is resolved instead,
    # and checked again once inside, below.
    if [[ -L "${PANEL_DIR}" ]]; then
        _rootlink=1
        if [[ "${_me}" -eq 0 ]]; then
            # A root run: the link's own target, and only one beyond the panel user's reach.
            # readlink -f would resolve the whole chain, and a target in the panel user's home (or
            # a link of its own further down) could be swapped for a link to <other> first; both
            # sides then resolved to <other>, and root pruned its stamp-named directories.
            _want="$(_r26a_fixed_target "${PANEL_DIR}")" || {
                warn "Old update snapshots not pruned: ${PANEL_DIR} leads where the panel user can write."
                return 0
            }
        else
            _want="$(readlink -f -- "${PANEL_DIR}" 2>/dev/null)" || return 0
        fi
    else
        _want="$(cd -P -- "$(dirname -- "${PANEL_DIR}")" 2>/dev/null && pwd -P)" || return 0
        _want="${_want%/}/$(basename -- "${PANEL_DIR}")"
    fi
    [[ -n "${_want}" ]] || return 0
    _want="${_want}/data/.backups"
    (
        cd -P -- "${PANEL_DIR}/data/.backups" 2>/dev/null || exit 0
        if [[ "$(pwd -P)" != "${_want}" ]]; then
            warn "Old update snapshots not pruned: ${PANEL_DIR}/data/.backups is reached through a link."
            exit 0
        fi
        # Inside now, so the directory is pinned: PANEL_DIR must still be that same root-made link,
        # or the readlink above may have read one the panel user swapped in and back out again.
        if [[ "${_rootlink}" -eq 1 ]] && { [[ ! -L "${PANEL_DIR}" ]] \
               || ! _r26a_link_trusted "${PANEL_DIR}" "${_me}" \
               || [[ "$(readlink -f -- "${PANEL_DIR}" 2>/dev/null)/data/.backups" != "${_want}" ]]; }; then
            warn "Old update snapshots not pruned: ${PANEL_DIR} changed while it was being checked."
            exit 0
        fi
        _snaps=()
        for _snap in [0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]-[0-9][0-9][0-9][0-9][0-9][0-9]; do
            [[ -d "${_snap}" && ! -L "${_snap}" ]] && _snaps+=("${_snap}")
        done
        for (( _i = ${#_snaps[@]} - 1 - KEEP_BACKUPS; _i >= 0; _i-- )); do
            rm -rf -- "./${_snaps[_i]}"
        done
    )
}

# Prefer RAM over swap on small game hosts. The default vm.swappiness=60 makes the kernel swap out
# pages the game/panel still want even when RAM is free, adding disk-latency stalls. 10 keeps active
# memory in RAM but still lets swap save us from OOM under real pressure (so we DON'T disable swap).
# Root-only (writes /etc/sysctl.d); namespaced file so it's easy to find/remove. Idempotent.
ensure_system_tuning() {
    [[ "${RUN_AS_ROOT}" -eq 1 ]] || return 0
    cat > /etc/sysctl.d/99-linuxgsm-panel.conf <<'SYSCTLEOF'
# LinuxGSM Panel host tuning — prefer RAM over swap (swap stays as an OOM safety net, just used less).
vm.swappiness=10
vm.vfs_cache_pressure=50
SYSCTLEOF
    sysctl --system >/dev/null 2>&1 || true
}

# Ubuntu 24.04 and later run needrestart after every apt run, and it restarts each service still using a
# library that was replaced. The panel's OS-update job is one: restarted, it emptied its own log and ran again
# from the top, so what the update had done was lost; a panel update, restore or repair running beside an apt
# run would be cut off half-way. These four units are one-off jobs, so they are left alone.
ensure_needrestart_rule() {
    [[ "${RUN_AS_ROOT}" -eq 1 ]] && [[ -d /etc/needrestart ]] || return 0
    # A file of its own, read after needrestart.conf. Every step may fail without ending the install.
    mkdir -p /etc/needrestart/conf.d && cat > /etc/needrestart/conf.d/linuxgsm-panel.conf <<'NEEDRESTARTEOF' || true
# LinuxGSM Panel: never restart the panel's own one-off jobs (OS update, panel update, restore, database repair).
$nrconf{override_rc}->{qr(^linuxgsm-panel-(os-update|self-update|restore|db-repair)\.service$)} = 0;
NEEDRESTARTEOF
}

# ── The privileged helper and its root-owned siblings ──────────────────────────────────────
# tools/panel-helper is copied to a root-owned location OUTSIDE the panel's checkout, together
# with db_maintenance.py, panel.conf and this installer. That placement is the entire point: the
# checkout belongs to the panel user and is rewritten by `git pull` on every self-update, so a
# helper living there would be panel-writable by design — and a privilege boundary the untrusted
# side can edit is not a boundary.
#
# THIS IS A FUNCTION, AND THE UPDATE PATH CALLS IT TOO. It used to be a straight-line block that
# sat AFTER the update path's `exit 0`, so an update — in-panel self-update, the CI auto-deploy,
# or a plain re-run of this script — refreshed the panel's code and left the installed helper at
# whatever version first placed it. The verb table grows nearly every release, and a stale helper
# answers a new verb with `unknown verb` + rc 2 and no fallback, so the feature behind it simply
# stopped working with no message anywhere. The grant was never re-evaluated either, which meant a
# host that first installed pre-helper kept NOPASSWD:ALL forever.
#
# Is this checkout's `origin` the repository THIS installer knows?
#
# The update path runs `git reset --hard refs/remotes/origin/<branch>` and then, as root, installs
# files out of the result — including tools/panel-helper over the path the sudoers rule names.
# `origin` is recorded in the panel-owned .git/config and `_gitc` runs git AS THE CHECKOUT OWNER, so
# a compromised panel could point it at a repository of its own and have root install its code as
# the privilege boundary. It cannot change THIS file: install.sh runs from a root-owned copy
# outside the checkout, so REPO_URL here is the thing to compare against.
#
# Running a fork is legitimate, so this does not refuse the update — the code still updates. It
# withholds only the ROOT-OWNED installs, which is the part that crosses a boundary, and says so.
# The panel's Diagnostics card already surfaces a helper/code version mismatch.
ORIGIN_TRUSTED=1
check_origin_trusted() {
    [[ -d "${PANEL_DIR}/.git" ]] || return 0
    local url
    url="$(_gitc remote get-url origin 2>/dev/null || echo)"
    case "${url}" in
        "${REPO_URL}"|"${REPO_URL%.git}"|"${REPO_URL%.git}.git") return 0 ;;
    esac
    ORIGIN_TRUSTED=0
    warn "This checkout's git origin is '${url:-unset}', not ${REPO_URL}."
    warn "Root-owned components (the privileged helper, db_maintenance, this installer) will NOT"
    warn "be refreshed from it. Re-run this installer by hand if you mean to update them."
    return 0
}

# ── Where root's copy of a boundary file comes from ────────────────────────────────────────────
# NOT the working tree. install_root_tools installs three files root-owned: the helper the sudoers
# rule names, db_maintenance.py (root runs it) and this installer (root runs it on every
# self-update). All three live in ${PANEL_DIR}, which belongs to the PANEL user, and the integrity
# argument was "fetch_code ran `git reset --hard` first, so these are upstream's bytes". They are
# not. Two untracked, panel-owned files inside .git/ defeat it, and _gitc runs git AS THE CHECKOUT
# OWNER, so git honours both:
#
#   * `git update-index --skip-worktree <path>` makes `reset --hard` leave that path alone.
#     Attacker content survives it — and so does a DELETION, which used to zero HELPER_OK and made
#     write_sudoers_grant widen the grant back to NOPASSWD:ALL. The panel user could delete its own
#     sudo restriction by removing a file it owns.
#   * a smudge filter (.git/info/attributes plus filter.<name>.smudge in .git/config) rewrites the
#     file DURING checkout, so `reset --hard` writes the filter's output, not the committed blob.
#
# check_origin_trusted() compares the remote URL and is blind to both.
#
# Reading the committed blob instead (`git cat-file blob HEAD:<path>` through _gitc) closed those
# two and left the rest of .git. The OBJECT STORE is panel-owned too, and git trusts it:
#
#   * a replace ref (`git replace <committed-blob> <attacker-blob>`, i.e. .git/refs/replace/<sha>)
#     makes cat-file return the attacker's bytes, while `rev-parse HEAD` still names the real
#     upstream commit;
#   * a loose object written under the committed blob's name shadows the packed original, and git
#     returns it without re-hashing.
#
# And with no .git at all, the tree was copied as-is. The panel user can delete its own .git.
#
# So when this runs as ROOT, a boundary file comes from something the panel user cannot write:
#
#   * a checkout that is ROOT'S OWN, tree and .git (the fresh path's staging folder, _fresh_fetch). It
#     is read directly, exactly as before; or else
#   * the OPERATOR'S SOURCE TREE — `sudo bash install.sh` run from a clone or an unpacked tarball
#     (SRC, when that is not ${PANEL_DIR}, and only while the installer running is that tree's own)
#     — when that directory, every directory above it, and every entry down to the file are beyond
#     the panel user's reach, with no symlink on the way down (_operator_src, _operator_file).
#     fetch_code has just copied that very working tree into ${PANEL_DIR}, so this keeps the
#     helper in step with the code it installed, and the operator chose it as root: refusing it
#     (no .git, a local or feature-branch commit, no network) protected nothing and left the
#     helper stale on every such update; or else
#   * ROOT'S OWN CLONE of REPO_URL (ROOT_GIT, below), fetched by root's git with no user or system
#     config. The panel's HEAD is only a request there: it is honoured only when root's clone has
#     that commit on the branch root verifies against, no older than root's source floor, with an
#     installer that enforces that floor (root_source_commit says which branch, and why each rule
#     is there). Nothing else from the panel's .git is read. A checkout at a commit upstream does
#     not have, or with no .git at all, gets NO refresh, and the installer says so.
#
# Run as the account that owns the checkout (a per-user install), none of this applies: that
# account can already rewrite the install.sh it is running.
#
# Either way the output is staged inside HELPER_DIR, which is root-owned 0755 and therefore not
# panel-writable. That is what closes the window between staging and `install`.
# Root-owned, outside the panel's checkout — see stage_root_source and SECURITY.md.
HELPER_DIR="/usr/local/lib/linuxgsm-panel"
# Classic sudo on a host whose `sudo` is sudo-rs (Ubuntu 26.04); can_already_sudo asks both.
SUDO_WS="/usr/bin/sudo.ws"
# The PATH sudo gives the helper (write_sudoers_grant's Defaults line). The helper's own CHILD_PATH
# is the same string, and a unit gate holds the two together.
HELPER_SECURE_PATH="/usr/sbin:/usr/bin:/sbin:/bin"
ROOT_GIT="${HELPER_DIR}/.source.git"
ROOT_SRC_COMMIT=""
ROOT_SRC_TRIED=0
# Root's SOURCE FLOOR: the newest commit of ${TRUSTED_BRANCH} root has staged its own pieces from.
# Root-owned 0644, in the root-owned HELPER_DIR, so the panel user can neither write nor replace
# it. root_source_commit refuses any commit the floor is not an ancestor of, and raises the floor to
# each commit of ${TRUSTED_BRANCH} it accepts, never lowering it. Absent (a fresh install, or a host
# that has not staged from root's clone since this was added), it is ROOT_SRC_FLOOR_SEED: e26a644,
# the first installer that staged from root's own clone instead of the panel-owned .git.
#
# THE NEXT LINE IS LOAD-BEARING TEXT, NOT JUST AN ASSIGNMENT. Root stages only from a commit whose
# install.sh contains it, exactly, as a whole line, and deploy.yml ships only such an installer: an
# installer from before the floor existed, once root-owned, would accept any older commit again.
# Every installer since carries this line, so changing it makes every installed copy refuse every
# newer commit. Never edit or move it; tests/unit part06 holds it in place.
ROOT_SRC_FLOOR_FILE="${HELPER_DIR}/.source-floor"
ROOT_SRC_FLOOR_SEED="e26a64417c7992a6d0a0de39e33437a1949efe7f"
# shellcheck disable=SC2016  # ROOT_SRC_FLOOR_FILE's line as TEXT: ${HELPER_DIR} must not expand
_ROOT_SRC_FLOOR_LINE='ROOT_SRC_FLOOR_FILE="${HELPER_DIR}/.source-floor"'

# Root's git, on root's clone, with no config it did not write: no user or system gitconfig (a
# `url.<x>.insteadOf` there would repoint REPO_URL, a credential helper would run as root), and no
# inherited GIT_* environment. The proxy variables are the only ones passed through.
_rootgit() {
    ${H_SUDO:-} env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
        GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0 GIT_ASKPASS=true \
        ${https_proxy:+https_proxy="${https_proxy}"} ${HTTPS_PROXY:+HTTPS_PROXY="${HTTPS_PROXY}"} \
        ${no_proxy:+no_proxy="${no_proxy}"} ${NO_PROXY:+NO_PROXY="${NO_PROXY}"} \
        git --git-dir="${ROOT_GIT}" "$@"
}

# Does the panel user have no hand in this checkout? True only when every file and directory in
# it, .git included, is root's. find does not follow symlinks, so a link is judged by its own owner.
# And nobody else can put another folder there after this looked (_panel_dir_fixed): a root-owned tree
# left in the panel user's home could be renamed into place for the look and away again.
_checkout_is_roots() {
    [[ -z "${FRESH_STAGE:-}" ]] || local PANEL_DIR="${FRESH_STAGE}/tree"   # root's own copy (_fresh_fetch)
    [[ -n "${FRESH_STAGE:-}" ]] || _panel_dir_fixed || return 1
    [[ -d "${PANEL_DIR}" ]] && [[ ! -L "${PANEL_DIR}" ]] || return 1
    [[ -z "$(find "${PANEL_DIR}" ! -uid 0 -print -quit 2>/dev/null)" ]]
}

# The panel user's uid and groups, for the reach tests below. Fails when there is no such account,
# so every reach test fails closed with it.
_panel_ids() {
    _PR_UID="$(id -u "${PANEL_USER:-}" 2>/dev/null)" && [[ -n "${_PR_UID}" ]] || return 1
    _PR_GIDS=" $(id -G "${PANEL_USER}" 2>/dev/null) "
}

# Can the panel user neither write this one entry nor replace what it holds? Judged on the entry
# itself — stat does not follow a symlink: it must not be the panel user's, nor writable by it
# through the group or other bits. A symlink's own mode means nothing, and a sticky directory
# (/tmp) is exempt from the mode test, because there only an entry's owner can remove or rename
# it; the callers judge every entry below on its own. Needs _panel_ids first.
_panel_cannot_write() {
    local st u g m
    st="$(stat -c '%u %g %a' -- "$1" 2>/dev/null)" || return 1
    read -r u g m <<< "${st}"
    m=$((8#${m}))
    [[ -n "${_PR_UID:-}" ]] && [[ "${u}" != "${_PR_UID}" ]] || return 1
    [[ ! -L "$1" ]] || return 0
    if [[ ! -d "$1" ]] || [[ $((m & 01000)) -eq 0 ]]; then
        [[ $((m & 02)) -eq 0 ]] || return 1
        [[ $((m & 020)) -eq 0 ]] || [[ "${_PR_GIDS#* "${g}" }" = "${_PR_GIDS}" ]] || return 1
    fi
}

# The operator's own source tree, resolved: `sudo bash install.sh` run from a clone or an unpacked
# tarball (SRC, the working directory) rather than inside ${PANEL_DIR}. Printed only when
#   * the installer running now is THAT tree's install.sh. Root is already executing a file from
#     it, so reading three more from it trusts nobody new — and that, not the working directory,
#     is what makes it the operator's choice. The panel's self-update verb runs the root-owned
#     copy in ${HELPER_DIR} with its working directory in the checkout, so it never qualifies,
#     wherever the panel user makes that directory lead;
#   * the directory is not ${PANEL_DIR} by any spelling (a symlinked home, or a link the panel
#     user put in its place) — the string comparison above is only a shortcut; and
#   * it and every directory above it are beyond the panel user's reach. Nothing INSIDE it is
#     consulted to decide that: judged after following links, a panel-owned checkout could vouch
#     for itself with `app.py -> /etc/passwd`.
_operator_src() {
    local rs p
    [[ -n "${SRC:-}" ]] && [[ "${SRC}" != "${PANEL_DIR}" ]] && _panel_ids || return 1
    rs="$(readlink -f -- "${SRC}" 2>/dev/null)" && [[ -d "${rs}" ]] || return 1
    [[ "$(readlink -f -- "${SCRIPT_PATH:-}" 2>/dev/null)" = "${rs}/install.sh" ]] || return 1
    [[ "${rs}" != "$(readlink -f -- "${PANEL_DIR}" 2>/dev/null)" ]] || return 1
    p="${rs}"
    while :; do
        _panel_cannot_write "${p}" || return 1
        [[ "${p}" != "/" ]] || break
        p="$(dirname -- "${p}")"
    done
    printf '%s\n' "${rs}"
}

# One boundary file in the operator's tree ($1, as _operator_src printed it; $2, the path below
# it). Every entry on the way down must be a real directory and the last a regular file — no
# symlink anywhere, so nothing is read from where a link lands — and none may be writable by the
# panel user. Prints the path to read.
_operator_file() {
    local p="$1" part
    local -a parts
    _panel_ids || return 1
    IFS=/ read -ra parts <<< "$2"
    for part in "${parts[@]}"; do
        case "${part}" in ""|.|..) return 1 ;; esac
        p="${p}/${part}"
        [[ ! -L "${p}" ]] && _panel_cannot_write "${p}" || return 1
    done
    [[ -f "${p}" ]] || return 1
    printf '%s\n' "${p}"
}

# Did the PANEL start this run, rather than someone running this installer as root by hand?
#
# It matters for one decision: which branch root verifies its own pieces against (see
# root_source_commit). PANEL_BRANCH reaches this script both ways, and only an operator's choice of
# it may decide what root installs as the privilege boundary.
#
# The two signs below are ones the panel user cannot remove, so it cannot pass for an operator:
#   * PANEL_SELF_UPDATE, which the helper's panel-self-update verb sets in the environment it builds
#     for this installer. It sets it AFTER copying its own environment, so no value the panel hands
#     sudo can take it away, and under the narrow grant that verb is the panel's only way to run
#     this installer as root. (Under the wide one the panel is root already; nothing here helps.)
#   * SUDO_UID naming the panel's own account. sudo sets it, and under the narrow grant the panel
#     cannot override it. It covers a helper from before PANEL_SELF_UPDATE existed running a newer
#     installer: an install_root_tools run that replaced the installer but failed on the helper.
# An operator's `sudo bash install.sh`, a root login and the CI deploy carry neither. The host
# terminal's password-gated sudo (PANEL_TERMINAL_SUDO) carries the second, because that shell runs
# AS the panel user, so a run started there counts as the panel's: a terminal the panel renders is
# one it can type into. Run it over SSH instead.
_panel_started_run() {
    [[ -z "${PANEL_SELF_UPDATE:-}" ]] || return 0
    local pu=""
    [[ -n "${SUDO_UID:-}" ]] && [[ -n "${PANEL_USER:-}" ]] || return 1
    pu="$(id -u "${PANEL_USER}" 2>/dev/null)" || return 1
    [[ -n "${pu}" ]] && [[ "${SUDO_UID}" = "${pu}" ]]
}

# Root's source floor, as a full commit id: the file's, or the seed when there is no file. A file
# that is there but is not one regular file holding one full id is NOT read as "no floor": falling
# back to the seed would lower it. Fails, having said so (on stderr: callers capture stdout),
# instead. The file's integrity is HELPER_DIR's: root-owned 0755, so only root creates or replaces
# anything in it — the same ground root's clone beside it stands on.
_source_floor() {
    local f="${ROOT_SRC_FLOOR_FILE}" v=""
    if [[ ! -e "${f}" ]] && [[ ! -L "${f}" ]]; then
        printf '%s\n' "${ROOT_SRC_FLOOR_SEED}"
        return 0
    fi
    if [[ -f "${f}" ]] && [[ ! -L "${f}" ]]; then
        v="$(head -c 100 -- "${f}" 2>/dev/null | tr -d '[:space:]')" || v=""
    fi
    case "${v}" in
        *[!0-9a-f]*|"") v="" ;;
    esac
    if [[ "${#v}" -ne 40 ]]; then
        warn "Root's source floor ${f} is not a single commit id, so root stages nothing until it is" >&2
        warn "fixed. Delete it to fall back to the built-in floor; the next update records it again." >&2
        return 1
    fi
    printf '%s\n' "${v}"
}

# Raise the floor to $1. Never lowers it: $1 must contain the current floor. Written beside the old
# one and renamed over it, so a reader never sees half a file.
_raise_source_floor() {
    local new="$1" cur="" tmp="${ROOT_SRC_FLOOR_FILE}.new"
    cur="$(_source_floor)" || return 1
    if [[ "${cur}" = "${new}" ]] && [[ -f "${ROOT_SRC_FLOOR_FILE}" ]]; then
        return 0
    fi
    _rootgit merge-base --is-ancestor "${cur}" "${new}" >/dev/null 2>&1 || return 1
    rm -f -- "${tmp}" 2>/dev/null || true
    if ( umask 022 && printf '%s\n' "${new}" > "${tmp}" ) 2>/dev/null \
       && chmod 0644 -- "${tmp}" 2>/dev/null && mv -f -- "${tmp}" "${ROOT_SRC_FLOOR_FILE}" 2>/dev/null; then
        return 0
    fi
    rm -f -- "${tmp}" 2>/dev/null || true
    return 1
}

# Does this commit's own install.sh enforce the floor? Read through, not `grep -q`: grep would exit
# at the first match and cat-file die of SIGPIPE writing the rest, failing the pipe exactly when it
# matches (this file runs on for about 90 KB past that line).
_enforces_source_floor() {
    local n=""
    n="$(_rootgit cat-file blob "$1:install.sh" 2>/dev/null \
         | grep -cxF -- "${_ROOT_SRC_FLOOR_LINE}" 2>/dev/null || true)"
    [[ "${n:-0}" -ge 1 ]] 2>/dev/null
}

# Which commit root may stage from: the checkout's HEAD, once root's own clone shows that commit is
# on the branch root verifies against — on its first-parent line, not merely reachable through a
# merge — no older than root's source floor, with an installer that enforces that floor.
# Sets ROOT_SRC_COMMIT; returns 1, having said why, otherwise.
# Asked once per run, however many files are staged.
#
# WHICH BRANCH. The panel names the branch it tracks (PANEL_BRANCH), and this verified the panel's
# HEAD against whatever that was — so a compromised panel plus any branch pushed to REPO_URL decided
# the root-owned helper. When the panel started this run (_panel_started_run), root verifies against
# ${TRUSTED_BRANCH} and nothing else; on any other branch it withholds its pieces, as it does for an
# untrusted origin, and says how to take them from that branch on purpose. When an operator runs
# this as root, PANEL_BRANCH is theirs to choose, and root follows it.
#
# THE FLOOR. Every commit ever on ${TRUSTED_BRANCH}'s first-parent line passes the check above, and
# the panel moves its own HEAD. So it could reset its checkout to an old commit and ask for a
# self-update, and root installed that commit's installer root-owned — one from before e26a644
# read the helper out of the panel-owned .git, where a planted replace ref then became the helper
# root installs. Root now refuses any commit its floor is not an ancestor of, and raises the floor
# to each commit of ${TRUSTED_BRANCH} it accepts. An operator's branch is the one exception: its
# TIP is accepted though it forked below the floor (the branch the operator chose, as they chose
# it), and staging from it leaves the floor where it is, so ${TRUSTED_BRANCH} is not locked out
# afterwards. No other commit of that branch is: below the tip, its first-parent line is
# ${TRUSTED_BRANCH}'s old history, and the panel moves its HEAD while this runs.
#
# THE FLOOR'S OWN FLOOR. An installer from before the floor existed ignores it, so staging one
# root-owned would let the NEXT run accept anything again — including e26a644's own ancestors. The
# seed alone does not stop that on a host with no floor file yet. So the commit's install.sh must
# carry _ROOT_SRC_FLOOR_LINE, which every installer that enforces the floor does.
root_source_commit() {
    if [[ "${ROOT_SRC_TRIED}" -eq 1 ]]; then
        [[ -n "${ROOT_SRC_COMMIT}" ]]
        return
    fi
    ROOT_SRC_TRIED=1
    local want="" branch="${DEFAULT_BRANCH}" floor="" tip=""
    [[ -d "${PANEL_DIR}/.git" ]] \
        && want="$(_gitc rev-parse --verify --quiet 'HEAD^{commit}' 2>/dev/null || true)"
    # The panel's git produced this, so it is a request, not a fact: a commit id, or nothing.
    #
    # The warnings below say only that root will not stage FROM this checkout. Which file that
    # leaves unrefreshed is each caller's to say — this answer is cached and shared, and the first
    # caller to ask is not always install_root_tools (a fresh install once asked it for recover.sh
    # alone, seconds after the helper had been placed, and was told the helper was not refreshed).
    case "${want}" in
        ""|*[!0-9a-f]*)
            warn "This checkout has no commit root can verify, so root stages nothing from it."
            return 1 ;;
    esac
    if _panel_started_run; then
        if [[ "${DEFAULT_BRANCH}" != "${TRUSTED_BRANCH}" ]]; then
            warn "The panel started this update on its branch '${DEFAULT_BRANCH}'. When the panel asks,"
            warn "root takes its own pieces only from ${REPO_URL}'s ${TRUSTED_BRANCH}, so it stages"
            warn "nothing from this checkout; the code still updates. To take them from"
            warn "'${DEFAULT_BRANCH}' on purpose, run the root-owned installer yourself (not in the"
            warn "panel's own terminal, which counts as the panel):"
            warn "    cd / && sudo PANEL_BRANCH=${DEFAULT_BRANCH} bash ${HELPER_DIR}/install.sh"
            return 1
        fi
        branch="${TRUSTED_BRANCH}"
    fi
    floor="$(_source_floor)" || return 1
    if ! ${H_SUDO:-} test -d "${ROOT_GIT}"; then
        _rootgit init --quiet --bare >/dev/null 2>&1 || {
            warn "Could not create root's copy of the repository at ${ROOT_GIT}."
            return 1; }
    fi
    # Into ONE fixed ref, whatever the branch. A ref named after the branch was never pruned, so
    # once the panel had tracked `fix` and then switched to `fix/x` (or the reverse), git refused
    # to create the new ref beside the old one and every later run warned "Could not fetch" and
    # left the helper stale. The ref only has to hold the tip this run compares against.
    #
    # On an operator's branch, ${TRUSTED_BRANCH} is fetched beside it, into a second fixed ref: the
    # floor is a commit of ${TRUSTED_BRANCH}, and a clone holding only a branch forked below it
    # would not know the floor at all.
    local -a refspecs=("+refs/heads/${branch}:refs/root-src/tip"
                       "+refs/heads/${RELEASE_SIG_BRANCH}:refs/root-src/signatures")
    [[ "${branch}" = "${TRUSTED_BRANCH}" ]] \
        || refspecs+=("+refs/heads/${TRUSTED_BRANCH}:refs/root-src/trusted")
    if ! _rootgit fetch --quiet --no-tags "${REPO_URL}" "${refspecs[@]}" >/dev/null 2>&1; then
        warn "Could not fetch ${REPO_URL} (${branch}) into root's own copy, so root stages"
        warn "nothing from this checkout. The panel still works; re-run to retry."
        return 1
    fi
    # On the branch's FIRST-PARENT line, not merely an ancestor of its tip: a merged pull request's
    # intermediate commit is an ancestor too, though the branch was never at it (see
    # _on_first_parent_line). refs/root-src/tip was written by the fetch just above, into root's own
    # tagless clone, so there is no other ref of that name for it to fall through to.
    if ! _on_first_parent_line _rootgit "${want}" refs/root-src/tip; then
        warn "This checkout is at ${want}, which is not on ${REPO_URL}'s ${branch}."
        warn "Root stages nothing from it."
        return 1
    fi
    if ! _rootgit merge-base --is-ancestor "${floor}" "${want}" >/dev/null 2>&1; then
        tip="$(_rootgit rev-parse --verify --quiet 'refs/root-src/tip^{commit}' 2>/dev/null || true)"
        if ! _rootgit cat-file -e "${floor}^{commit}" 2>/dev/null \
           && { [[ "${branch}" = "${TRUSTED_BRANCH}" ]] || [[ "${want}" != "${tip}" ]]; }; then
            warn "Root's source floor ${floor} is not in ${REPO_URL}'s history, so root"
            warn "stages nothing. If this installer now points at another repository, delete"
            warn "${ROOT_SRC_FLOOR_FILE} to start its floor again."
            return 1
        fi
        if [[ "${branch}" = "${TRUSTED_BRANCH}" ]] || [[ "${want}" != "${tip}" ]]; then
            warn "This checkout is at ${want}, older than root's source floor ${floor}."
            warn "Root never goes back below it, so it stages nothing from this checkout. (The floor"
            warn "is the newest commit of ${TRUSTED_BRANCH} root has staged from: ${ROOT_SRC_FLOOR_FILE}.)"
            return 1
        fi
    fi
    if ! _enforces_source_floor "${want}"; then
        warn "This checkout is at ${want}, whose installer predates root's source floor: installed"
        warn "root-owned, it would accept older commits again. Root stages nothing from it."
        return 1
    fi
    # And SIGNED: root stages its own pieces only from a release signed with this host's release
    # key, read from root's own clone (the signatures fetched into it by root's git) and checked
    # against root's own copy of the key (_release_key_file) — nothing from the panel's .git. The
    # panel moves its own HEAD, so without this a commit pushed by whoever holds the GitHub
    # account, once the panel had been put on it, became the helper root installs.
    if ! _release_signed _rootgit refs/root-src/signatures "${want}" "${branch}"; then
        if _unsigned_override; then
            warn "Staging root's pieces from ${want} WITHOUT a release signature: PANEL_ALLOW_UNSIGNED_UPDATE=1 was given by hand."
        else
            warn "This checkout is at ${want}, which is not a release signed with this host's release"
            warn "key for ${branch}. Root stages nothing from it."
            return 1
        fi
    fi
    ROOT_SRC_COMMIT="${want}"
    # Raised only by a commit of the trusted branch. An operator's branch forks from it and may
    # never be merged as itself (a squash merge makes a new commit), so a floor on the branch would
    # leave every later commit of the trusted branch below it, and root refusing them all.
    if [[ "${branch}" = "${TRUSTED_BRANCH}" ]] && ! _raise_source_floor "${want}"; then
        warn "Could not record ${want} as root's source floor in ${ROOT_SRC_FLOOR_FILE}; it stays"
        warn "where it was. Root still stages from this commit."
    fi
}

# A fresh install stages from root's own checkout, without root_source_commit, so it would leave
# the floor at the seed until the first update through root's clone — and a compromised panel could
# ask root to go back to any commit between the two. Raise it here to the commit that checkout is
# at, when root's own clone shows that commit on ${TRUSTED_BRANCH}'s first-parent line. A branch or
# a local commit leaves the floor alone, as does no network. Root runs git in that checkout only
# because every file in it, .git included, is root's (_checkout_is_roots). An operator's own tree
# is not read this way — nothing checks who can write its .git — so a root update from one leaves
# the floor to the next update through root's clone.
_record_own_source_floor() {
    [[ -z "${FRESH_STAGE:-}" ]] || local PANEL_DIR="${FRESH_STAGE}/tree"   # root's own copy (_fresh_fetch)
    [[ "$(id -u)" -eq 0 ]] && _checkout_is_roots && [[ -d "${PANEL_DIR}/.git" ]] || return 0
    local have=""
    have="$(git -C "${PANEL_DIR}" rev-parse --verify --quiet 'HEAD^{commit}' 2>/dev/null || true)"
    case "${have}" in ""|*[!0-9a-f]*) return 0 ;; esac
    _source_floor >/dev/null 2>&1 || return 0
    if ! ${H_SUDO:-} test -d "${ROOT_GIT}"; then
        _rootgit init --quiet --bare >/dev/null 2>&1 || return 0
    fi
    _rootgit fetch --quiet --no-tags "${REPO_URL}" \
        "+refs/heads/${TRUSTED_BRANCH}:refs/root-src/tip" >/dev/null 2>&1 || return 0
    _on_first_parent_line _rootgit "${have}" refs/root-src/tip || return 0
    _raise_source_floor "${have}" || true
    return 0
}

# Answer root_source_commit in THIS shell, before any `x="$(stage_root_source …)"`. Those run in a
# subshell, so an answer found there is lost when it exits (the fetch would repeat for every file),
# and its warnings would land in the captured path instead of on the screen. Always returns 0: the
# staging calls that follow each report their own failure.
_prepare_root_source() {
    if [[ "$(id -u)" -eq 0 ]] && ! _checkout_is_roots && ! _operator_src >/dev/null; then
        root_source_commit || true
    fi
    return 0
}

stage_root_source() {
    [[ -z "${FRESH_STAGE:-}" ]] || local PANEL_DIR="${FRESH_STAGE}/tree"   # root's own copy (_fresh_fetch)
    local rel="$1" out="${HELPER_DIR}/.stage-$2" osrc="" from=""
    ${H_SUDO} rm -f "${out}" 2>/dev/null || true
    if [[ "$(id -u)" -eq 0 ]] && ! _checkout_is_roots && osrc="$(_operator_src)" \
       && from="$(_operator_file "${osrc}" "${rel}")"; then
        # Root, installing from the operator's own tree: the working tree fetch_code just copied
        # in, read at the path the reach test walked.
        cp -- "${from}" "${out}" 2>/dev/null || { rm -f "${out}" 2>/dev/null; return 1; }
    elif [[ "$(id -u)" -eq 0 ]] && ! _checkout_is_roots; then
        # Root, and the panel user owns some of the checkout: its tree, its .git, or both.
        root_source_commit >&2 || { ${H_SUDO} rm -f "${out}" 2>/dev/null; return 1; }
        _rootgit cat-file blob "${ROOT_SRC_COMMIT}:${rel}" 2>/dev/null \
            | ${H_SUDO} tee "${out}" >/dev/null 2>&1 || { ${H_SUDO} rm -f "${out}" 2>/dev/null; return 1; }
    elif [[ -d "${PANEL_DIR}/.git" ]]; then
        # A checkout the running account owns outright: root's before the chown, or the invoking
        # user's own on a per-user install.
        _gitc cat-file blob "HEAD:${rel}" 2>/dev/null \
            | ${H_SUDO} tee "${out}" >/dev/null 2>&1 || { ${H_SUDO} rm -f "${out}" 2>/dev/null; return 1; }
    else
        # No git: a tarball / --src install, in a tree the running account owns.
        ${H_SUDO} cp -- "${PANEL_DIR}/${rel}" "${out}" 2>/dev/null \
            || { ${H_SUDO} rm -f "${out}" 2>/dev/null; return 1; }
    fi
    [[ -s "${out}" ]] || { ${H_SUDO} rm -f "${out}" 2>/dev/null; return 1; }
    ${H_SUDO} chown root:root "${out}" 2>/dev/null || true
    printf '%s\n' "${out}"
}

# A file root stages from its source: panel/install/<name> where that source has it, <name> at the
# root where it does not (see _tree_file). stage_root_source keeps every check it makes on either.
#
# Root installing from the operator's own tree picks the path in THAT tree first: stage_root_source
# reads the operator's tree only for a path the tree holds, and for any other it falls through to
# root's verified clone, which fetches, checks signatures and can raise root's source floor. A miss
# on the moved path there sent every operator run of today's layout down that branch for nothing,
# with a false "root stages nothing from this checkout" (review of #503).
stage_panel_file() {
    local osrc=""
    if [[ "$(id -u)" -eq 0 ]] && ! _checkout_is_roots && osrc="$(_operator_src)"; then
        if _operator_file "${osrc}" "${MOVED_DIR}/$1" >/dev/null; then
            stage_root_source "${MOVED_DIR}/$1" "$2"
        else
            stage_root_source "$1" "$2"
        fi
        return
    fi
    stage_root_source "${MOVED_DIR}/$1" "$2" || stage_root_source "$1" "$2"
}

# ── The recovery command ───────────────────────────────────────────────────────────────────────
# `sudo linuxgsm-panel-recover` is what this installer prints as the lockout remedy and what
# README documents, so it runs as ROOT. It used to be a symlink to ${PANEL_DIR}/recover.sh — a
# file inside the checkout, which this script chowns to the panel user. A compromised panel
# rewrote it and waited for the operator to reach for the documented recovery command. recover.sh
# is careful to drop to the service user before it touches the database, but that is line 112:
# everything above it is root, and an attacker replaces the whole file anyway.
#
# So install a root-owned copy beside the helper, taken from the COMMIT rather than the working
# tree (stage_root_source explains why that distinction matters), and point the symlink at that.
#
# When no fresh copy can be staged, what happens depends on who is running this:
#   * ROOT never points the link into ${PANEL_DIR}. A root run always hands that directory to the
#     service user (the fresh path chowns it straight after), so a link there is the hole above.
#     It keeps a root-owned copy already in place, stale but safe, or else links nothing — and
#     unlinks one an older installer aimed at the checkout. root_source_commit refuses more than
#     the old copy-the-tree path did (no .git, a commit not on upstream's branch, no network), so
#     this is a branch real root installs reach, not a corner.
#   * the ACCOUNT THAT OWNS THE CHECKOUT (a per-user install, run as that user) falls back to
#     ${PANEL_DIR}/recover.sh. That account can already rewrite anything it would run, so the
#     boundary is not what it loses, and a working recovery command is worth more there.
install_recovery_command() {
    local link="/usr/local/bin/linuxgsm-panel-recover" stage="" target=""
    # The origin gate belongs HERE, not at the call sites, because this is the one root-owned file
    # an untrusted origin could still place. On the update path fetch_code has already done
    # `git reset --hard refs/remotes/origin/<branch>`, so HEAD — which stage_root_source reads
    # from — is the untrusted commit by the time check_origin_trusted runs. install_root_tools
    # self-gates and write_sudoers_grant is gated at both its call sites, so the helper,
    # db_maintenance, the installer and the grant were all correctly withheld; this was not, and it
    # installs root:root 0755 and points `sudo linuxgsm-panel-recover` at the result. That is
    # precisely the attack the comment above describes, with the added sting that the operator has
    # just been TOLD "Root-owned components … will NOT be refreshed from it".
    #
    # Leaving the existing command untouched is the deliberate trade, the same one
    # install_root_tools makes: a host keeps whatever recovery command it already had rather than
    # being handed one from a source this installer does not trust. Returning before the fallback
    # matters too — that branch points the symlink into ${PANEL_DIR}, which is panel-writable.
    if [[ "${ORIGIN_TRUSTED:-1}" -ne 1 ]]; then
        warn "Leaving \`linuxgsm-panel-recover\` as it is — it would have come from an untrusted origin."
        return 0
    fi
    H_SUDO=""; [[ "$(id -u)" -ne 0 ]] && H_SUDO="sudo"
    if ${H_SUDO} install -d -o root -g root -m 0755 "${HELPER_DIR}" 2>/dev/null \
       && _prepare_root_source \
       && stage="$(stage_panel_file recover.sh recover.sh)" \
       && ${H_SUDO} install -o root -g root -m 0755 "${stage}" "${HELPER_DIR}/recover.sh" 2>/dev/null; then
        target="${HELPER_DIR}/recover.sh"
        ${H_SUDO} rm -f "${stage}" 2>/dev/null || true
    elif [[ "$(id -u)" -eq 0 ]]; then
        if [[ -f "${HELPER_DIR}/recover.sh" ]] && [[ ! -L "${HELPER_DIR}/recover.sh" ]] \
           && [[ "$(stat -c '%U' "${HELPER_DIR}/recover.sh" 2>/dev/null)" = "root" ]]; then
            target="${HELPER_DIR}/recover.sh"
            warn "The recovery command was not refreshed; \`linuxgsm-panel-recover\` keeps the"
            warn "root-owned copy already in ${HELPER_DIR}."
        else
            warn "No root-owned recovery command could be placed, so \`linuxgsm-panel-recover\` is not"
            warn "linked: root must not run a file from the panel's checkout. Re-run this installer"
            warn "once it can stage one (a clone of ${REPO_URL:-the repository}'s ${DEFAULT_BRANCH:-main}, or with network access)."
            if [[ "$(readlink "${link}" 2>/dev/null)" = "${PANEL_DIR}/recover.sh" ]]; then
                rm -f "${link}" 2>/dev/null || true
                warn "Removed the old link that pointed it at ${PANEL_DIR}/recover.sh."
            fi
        fi
    elif [[ -f "$(panel_file recover.sh)" ]]; then
        target="$(panel_file recover.sh)"
        warn "Recovery command points into the checkout — no root-owned copy could be placed."
        warn "Re-run this installer as root so \`sudo linuxgsm-panel-recover\` is not panel-writable."
    fi
    # The uninstaller, root-owned beside it, for the same reason: README's root uninstall runs it
    # as root, and the copy in the checkout is the panel user's to rewrite — a compromised panel
    # waited for the operator to do the obvious thing at the moment they suspected it. Placed from
    # the same commit on every install and update; when it cannot be staged, a root-owned copy
    # already there is kept, and nothing in the checkout is ever pointed at.
    local ustage=""
    if ustage="$(stage_panel_file uninstall.sh uninstall.sh)"; then
        ${H_SUDO} install -o root -g root -m 0755 "${ustage}" "${HELPER_DIR}/uninstall.sh" 2>/dev/null \
            || warn "Could not place the root-owned uninstaller at ${HELPER_DIR}/uninstall.sh."
        ${H_SUDO} rm -f "${ustage}" 2>/dev/null || true
    fi
    [[ -n "${target}" ]] || return 0
    ${H_SUDO} ln -sf "${target}" "${link}" 2>/dev/null || true
}

# ── Tailscale SSH on this host: the operator's choice, recorded root-owned ──────────────────────
# Tailscale SSH lets the TAILNET decide who may log in here as root, by its own SSH policy. The
# panel's Connect joins a host through a login link, and whoever opens that link picks the tailnet;
# so if the panel's account could ask for SSH, a compromised panel could hand some tailnet root
# logins on this host. Whether the panel may turn it on is therefore asked HERE, and recorded in
# the root-owned panel.conf as `tailscale_ssh=yes|no`; the helper refuses `--ssh` and `tailscale-ssh
# on` without "yes". Joining without SSH, and turning it off, stay open to the panel.
#
# Prints "yes|no <why>", why being env|kept|running|asked|default. `PANEL_TAILSCALE_SSH=1 ./install.sh` (or 0) decides. Unset, the choice already
# recorded is kept, so an update never changes it. With none recorded: a host already running
# Tailscale SSH is recorded "yes", so it keeps working exactly as before (it was turned on deliberately);
# otherwise the question is asked when someone is at a terminal, and the answer is no by default
# and whenever nobody is there to ask (a self-update, `curl | bash` with no tty, CI).
#
# The question goes to /dev/tty, never stdout: this runs inside $( ), so stdout is a pipe and
# stderr is what says whether a person is watching.
_r25a_tailscale_ssh_choice() {
    local _conf="$1" _prev="" _ans="" _env="${PANEL_TAILSCALE_SSH:-}"
    # Never on a run the PANEL started (PANEL_SELF_UPDATE): the choice is the operator's, and the
    # helper's environment for that run is its own (_self_update_env), but this must not rest on it.
    [[ -z "${PANEL_SELF_UPDATE:-}" ]] || _env=""
    case "${_env}" in
        1|yes|true) echo "yes env"; return 0 ;;
        0|no|false) echo "no env"; return 0 ;;
    esac
    if [[ -f "${_conf}" ]]; then
        _prev="$(sed -n 's/^tailscale_ssh=//p' "${_conf}" 2>/dev/null | tail -n 1)" || _prev=""
    fi
    case "${_prev}" in
        yes|no) echo "${_prev} kept"; return 0 ;;
    esac
    if command -v tailscale >/dev/null 2>&1 \
       && LC_ALL=C.UTF-8 timeout 10 tailscale debug prefs 2>/dev/null \
          | python3 -I -c 'import json,sys;sys.exit(0 if json.load(sys.stdin).get("RunSSH") is True else 1)' \
            >/dev/null 2>&1; then
        echo "yes running"; return 0
    fi
    if [[ -t 2 ]] && ( exec </dev/tty ) 2>/dev/null; then
        {
            printf '\nAllow the panel to turn on Tailscale SSH for this host? With it on, the tailnet\n'
            printf 'this host joins decides who may log in here (as root, by its SSH rules).\n'
            printf 'Joining Tailscale from the panel works either way. [y/N] '
        } >/dev/tty 2>/dev/null
        IFS= read -r -t 120 _ans </dev/tty 2>/dev/null || _ans=""
        case "${_ans}" in
            y|Y|yes|YES|Yes) echo "yes asked" ;;
            *) echo "no asked" ;;
        esac
        return 0
    fi
    echo "no default"
    return 0
}

# ── The panel host's own root grant: the operator's choice, recorded root-owned ─────────────────
# A panel that only manages REMOTE servers needs no sudo on its own host. The way to say so used to
# be "delete /etc/sudoers.d/linuxgsm-panel", and the next update — the by-hand root update the same
# advice prescribed — wrote it straight back, every time, with nothing but the routine "sudo grant:
# narrow" line to show it. The choice is recorded in the root-owned panel.conf as
# `local_grant=yes|no` instead, beside tailscale_ssh, and write_sudoers_grant and
# write_terminal_sudo_grant both honour "no": the files are removed and never written.
#
# Prints "yes|no <why>", why being env|kept|deleted|default. `PANEL_LOCAL_GRANT=0 ./install.sh`
# turns the grant off (=1 puts it back). Unset, the recorded choice is kept, so an update never
# changes it. With none recorded: an UPDATE run as root on a host whose grant file is already gone
# is "no" — the operator deleted it, as the earlier advice said to, and this records that so it
# stays deleted; anything else is "yes", as before. A run the panel started (PANEL_SELF_UPDATE)
# never takes the answer from the environment: the grant is the operator's to decide.
#
# The file is named literally here (not through a variable) so the check that runs this function
# can point it at a throwaway directory exactly as it does write_sudoers_grant.
_r39d_local_grant_choice() {
    local _conf="$1" _prev="" _env="${PANEL_LOCAL_GRANT:-}"
    [[ -z "${PANEL_SELF_UPDATE:-}" ]] || _env=""
    case "${_env}" in
        1|yes|true) echo "yes env"; return 0 ;;
        0|no|false) echo "no env"; return 0 ;;
    esac
    if [[ -f "${_conf}" ]]; then
        _prev="$(sed -n 's/^local_grant=//p' "${_conf}" 2>/dev/null | tail -n 1)" || _prev=""
    fi
    case "${_prev}" in
        yes|no) echo "${_prev} kept"; return 0 ;;
    esac
    if [[ "${IS_UPDATE:-0}" -eq 1 ]] && [[ "${RUN_AS_ROOT:-0}" -eq 1 ]] \
       && [[ ! -e /etc/sudoers.d/linuxgsm-panel ]]; then
        echo "no deleted"; return 0
    fi
    echo "yes default"
    return 0
}

# ── Root's crontab on this host: the operator's choice, recorded root-owned ──────────────────────
# The panel owner's root cron page (Settings > Schedules) reads and installs root's crontab through
# the helper's root-crontab-read and root-crontab-write. A verb that installs root's crontab is root
# on this host, which the narrow grant otherwise keeps from the panel's account; so the helper
# refuses both unless panel.conf records `root_cron=yes`, which only this installer writes.
#
# Prints "yes|no <why>", why being env|kept|default. `PANEL_ROOT_CRON=1 ./install.sh` opens it (=0
# closes it). Unset, the recorded choice is kept, so an update never changes it; with none it is
# no. A run the panel started (PANEL_SELF_UPDATE) never takes the answer from the environment.
_d1_root_cron_choice() {
    local _conf="$1" _prev="" _env="${PANEL_ROOT_CRON:-}"
    [[ -z "${PANEL_SELF_UPDATE:-}" ]] || _env=""
    case "${_env}" in
        1|yes|true) echo "yes env"; return 0 ;;
        0|no|false) echo "no env"; return 0 ;;
    esac
    if [[ -f "${_conf}" ]]; then
        _prev="$(sed -n 's/^root_cron=//p' "${_conf}" 2>/dev/null | tail -n 1)" || _prev=""
    fi
    case "${_prev}" in
        yes|no) echo "${_prev} kept"; return 0 ;;
    esac
    echo "no default"
    return 0
}

# ── Let's Encrypt certificates the panel may copy: the operator's choice, recorded root-owned ─────
# Settings > HTTPS certificate copies a certbot certificate into the panel through the helper's
# tls-le-copy: root reads a private key the panel's account cannot. So the helper copies only the
# names panel.conf records as `tls_le_names` (comma-separated), which only this installer writes;
# any other certificate on the host (a mail server's, a website's) stays root's alone.
#
# Prints the names to record. `PANEL_TLS_LE_NAMES=panel.example.com ./install.sh` sets them (a
# comma-separated list; `none` clears it). Unset, the recorded names are kept, so an update never
# changes them; with none recorded, none. A run the panel started (PANEL_SELF_UPDATE) never takes
# them from the environment. Anything that is not a certificate name is left out.
_b1_tls_le_names_choice() {
    local _conf="$1" _src="" _out="" _n=""
    if [[ -n "${PANEL_TLS_LE_NAMES:-}" ]] && [[ -z "${PANEL_SELF_UPDATE:-}" ]]; then
        _src="${PANEL_TLS_LE_NAMES}"
        [[ "${_src}" != "none" ]] || _src=""
    elif [[ -f "${_conf}" ]]; then
        _src="$(sed -n 's/^tls_le_names=//p' "${_conf}" 2>/dev/null | tail -n 1)" || _src=""
    fi
    local _label='[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?' _names=()
    IFS=',' read -r -a _names <<< "${_src}" || true
    for _n in "${_names[@]}"; do
        _n="${_n//[[:space:]]/}"
        if [[ "${_n}" =~ ^${_label}(\.${_label})*$ ]] && [[ "${#_n}" -le 253 ]] && [[ ",${_out}," != *",${_n},"* ]]; then
            _out="${_out:+${_out},}${_n}"
        fi
    done
    printf '%s\n' "${_out}"
    return 0
}

# ── the panel's own port, recorded root-owned ────────────────────────────────────────────────────
# The helper's `tailscale-serve` (Serve, and Funnel to the internet) publishes ONE port: the one
# panel.conf records as `panel_port`. The panel's account cannot change that file, so a compromised
# panel cannot point Serve or Funnel at another local service. The panel moves it through the
# helper's `panel-port-record` when its own port changes (to a port no other account listens on).
#
# Prints the port to record, or nothing. A fresh install's port was just chosen free by this run
# (_R25J_CHOSEN_PORT). Otherwise config.json's port, which the panel's account can edit, is taken
# only when it is the one already recorded or no other account is listening on it; else the
# recorded one is kept.
_R25J_CHOSEN_PORT=""
_r25j_panel_port_to_record() {
    local _conf="$1" _prev="" _cfg="" _owner_uid=""
    if [[ -n "${_R25J_CHOSEN_PORT}" ]]; then
        echo "${_R25J_CHOSEN_PORT}"; return 0
    fi
    if [[ -f "${_conf}" ]]; then
        _prev="$(sed -n 's/^panel_port=//p' "${_conf}" 2>/dev/null | tail -n 1)" || _prev=""
    fi
    _r25j_is_panel_port "${_prev}" || _prev=""
    _cfg="$(_r26a_cfg_port)" || _cfg=""
    _r25j_is_panel_port "${_cfg}" || _cfg=""
    # The tree's account by _r42i_tree_owner's rule: PANEL_DIR's own entry can be a root-owned link.
    # Nothing there leaves it empty, as the stat it replaced did.
    if [[ -e "${PANEL_DIR}" ]] || [[ -L "${PANEL_DIR}" ]]; then
        _owner_uid="$(id -u "$(_r42i_tree_owner)" 2>/dev/null)" || _owner_uid=""
    fi
    # A panel still RUNNING on the recorded port keeps it. config.json's port is the next start's:
    # after a port change whose restart could not be scheduled the panel put the record back on the
    # port it still serves, and a re-run that updates nothing (no restart) wrote config.json's over
    # it, so the helper refused Serve for the port the panel listened on. The full update stops
    # the panel before this runs, and its restart binds config.json's, which is then taken.
    if [[ -n "${_prev}" ]] && [[ -n "${_cfg}" ]] && [[ "${_cfg}" != "${_prev}" ]] && [[ -n "${_owner_uid}" ]] \
            && _r32a_owner_listens "${_prev}" "${_owner_uid}" && ! _r32a_owner_listens "${_cfg}" "${_owner_uid}"; then
        echo "${_prev}"; return 0
    fi
    if [[ -n "${_cfg}" ]] && { [[ "${_cfg}" == "${_prev}" ]] \
            || { [[ -n "${_owner_uid}" ]] && ! _r25j_port_held_by_other "${_cfg}" "${_owner_uid}"; }; }; then
        echo "${_cfg}"
    else
        echo "${_prev}"
    fi
    return 0
}

# 1024..65535: the helper's own definition (v_r25j_panel_port), which reads anything below 1024 as
# no record at all. This took 1000..1023 too, and wrote a record the helper then ignored.
_r25j_is_panel_port() {
    [[ "$1" =~ ^[1-9][0-9]{3,4}$ ]] && [[ "$1" -ge 1024 ]] && [[ "$1" -le 65535 ]]
}

# Whether an account other than uid $2 holds a TCP LISTEN socket on port $1 (unreadable counts as
# yes). From the kernel's socket tables, which name each socket's owner.
_r25j_port_held_by_other() {
    python3 -I - "$1" "$2" <<'PYEOF'
import sys
port, owner = int(sys.argv[1]), int(sys.argv[2])
uids, read = set(), False
for path in ("/proc/net/tcp", "/proc/net/tcp6"):
    try:
        with open(path, encoding="ascii", errors="replace") as fh:
            rows = fh.read().splitlines()[1:]
    except OSError:
        continue  # tcp6 is absent with IPv6 off; the other table still answers
    read = True
    for row in rows:
        f = row.split()
        if len(f) >= 8 and f[3] == "0A" and ":" in f[1]:
            try:
                if int(f[1].rsplit(":", 1)[1], 16) == port:
                    uids.add(int(f[7]))
            except ValueError:
                pass  # a malformed row names no socket
sys.exit(0 if (not read or uids - {owner}) else 1)
PYEOF
}

# Whether uid $2 itself holds a TCP LISTEN socket on port $1 (unreadable counts as no: the answer
# then is config.json's port, as before this was asked). From the same kernel tables.
_r32a_owner_listens() {
    python3 -I - "$1" "$2" <<'PYEOF'
import sys
port, owner = int(sys.argv[1]), int(sys.argv[2])
for path in ("/proc/net/tcp", "/proc/net/tcp6"):
    try:
        with open(path, encoding="ascii", errors="replace") as fh:
            rows = fh.read().splitlines()[1:]
    except OSError:
        continue
    for row in rows:
        f = row.split()
        try:
            if len(f) >= 8 and f[3] == "0A" and int(f[1].rsplit(":", 1)[1], 16) == port and int(f[7]) == owner:
                sys.exit(0)
        except ValueError:
            continue  # a malformed row names no socket
sys.exit(1)
PYEOF
}

# ── The helper, run from root's bytecode ────────────────────────────────────────────────────────
# Python compiles the script it is handed on every run and never caches it, and compiling the
# helper's 400+ KB was more than half of every privileged call's CPU. So the path the sudoers rule
# names holds tools/panel_helper_entry.py, a small root-owned entry, and the helper's code sits
# beside it with bytecode root compiled here (a checked-hash pyc, PEP 552). The entry uses that
# bytecode only when the directory chain and both files are root-owned and writable by nobody else
# and the pyc's source hash matches the code file; otherwise it compiles the code it read. When the
# directory chain or the code file fails that test it runs nothing and exits 1.
# The grant does not change: sudo still runs one command, ${HELPER_DST}.
#
# Order: the code, then its bytecode, then the entry. Until the last step the old helper at
# ${HELPER_DST} is untouched, and a call that meets new code with an old pyc compiles the code.
# $1 = staged tools/panel-helper, $2 = staged tools/panel_helper_entry.py. Fails when any step does,
# and the caller then places tools/panel-helper at ${HELPER_DST} whole, as before the entry.
HELPER_CODE="${HELPER_DIR}/panel-helper-code.py"
HELPER_TRUST_TOP="/"   # where the entry's ownership walk starts (TOP in tools/panel_helper_entry.py)
install_helper_code() {
    local pyc_stage="${HELPER_DIR}/.stage-panel-helper-code.pyc" rc=0
    ${H_SUDO} rm -f "${pyc_stage}" 2>/dev/null || true
    # The system interpreter the entry runs under, isolated and from /, writing no cache of its own.
    # py_compile reads the staged file and runs none of it; dfile names the installed path, which is
    # what a traceback shows.
    (cd / && ${H_SUDO} /usr/bin/python3 -I -B -c '
import py_compile, sys
py_compile.compile(sys.argv[1], cfile=sys.argv[2], dfile=sys.argv[3], doraise=True, optimize=0,
                   invalidation_mode=py_compile.PycInvalidationMode.CHECKED_HASH)
' "$1" "${pyc_stage}" "${HELPER_CODE}") >/dev/null 2>&1 || rc=1
    if [[ "${rc}" -eq 0 ]]; then
        ${H_SUDO} install -o root -g root -m 0644 "$1" "${HELPER_CODE}" 2>/dev/null \
            && ${H_SUDO} install -o root -g root -m 0644 "${pyc_stage}" "${HELPER_CODE}c" 2>/dev/null || rc=1
    fi
    # The entry runs nothing when a directory from / down or the code file is not root's alone
    # (tools/panel_helper_entry.py, "WHEN NOTHING RUNS"). Its own check, run here on the placed code
    # file before the entry goes in, keeps a host whose directories fail it (a group-writable
    # /usr/local, say) from getting an entry that refuses every call: it gets the helper whole.
    if [[ "${rc}" -eq 0 ]] && ! (cd / && ${H_SUDO} /usr/bin/python3 -I -B -c '
import importlib.machinery as m, importlib.util as u, os, sys
loader = m.SourceFileLoader("panel_helper_entry", sys.argv[1])
entry = u.module_from_spec(u.spec_from_loader(loader.name, loader))
loader.exec_module(entry)
entry.load(sys.argv[2], os.geteuid(), sys.argv[3])
' "$2" "${HELPER_DIR}" "${HELPER_TRUST_TOP:-/}") >/dev/null 2>&1; then
        info "A directory above ${HELPER_DIR} is not root's alone, so the helper is placed whole."
        rc=1
    fi
    if [[ "${rc}" -eq 0 ]]; then
        ${H_SUDO} install -o root -g root -m 0755 "$2" "${HELPER_DST}" 2>/dev/null || rc=1
    fi
    ${H_SUDO} rm -f "${pyc_stage}" 2>/dev/null || true
    return "${rc}"
}

# Sets HELPER_OK / ROOT_TOOLS_OK, which write_sudoers_grant reads.
install_root_tools() {
    # The operator's choice on the host's own root grant, read FIRST: before the early returns below
    # (write_terminal_sudo_grant runs whatever they decide) and before panel.conf is rewritten.
    local _lg_why=""
    read -r LOCAL_GRANT_CHOICE _lg_why <<< "$(_r39d_local_grant_choice "${HELPER_DIR}/panel.conf")" || true
    [[ "${LOCAL_GRANT_CHOICE:-}" == "no" ]] || LOCAL_GRANT_CHOICE=yes
    if [[ "${_lg_why}" == "deleted" ]]; then
        info "/etc/sudoers.d/linuxgsm-panel was deleted, so this host keeps no root grant for the panel:"
        info "  recorded local_grant=no (PANEL_LOCAL_GRANT=1 puts the grant back)."
    fi
    if [[ "${ORIGIN_TRUSTED:-1}" -ne 1 ]]; then
        # Leave HELPER_OK / ROOT_TOOLS_OK as they are: write_sudoers_grant is skipped alongside
        # this, so the host keeps whatever grant it already had rather than being widened.
        return 0
    fi
    HELPER_OK=0
    ROOT_TOOLS_OK=0
    HELPER_DST="${HELPER_DIR}/panel-helper"
    INSTALLER_DST="${HELPER_DIR}/install.sh"
    DBM_DST="${HELPER_DIR}/db_maintenance.py"
    PANEL_CONF="${HELPER_DIR}/panel.conf"
    H_SUDO=""; [[ "$(id -u)" -ne 0 ]] && H_SUDO="sudo"

    local _stage="" _istage="" _estage=""

    # Root-owned and 0755 BEFORE anything is staged into it: stage_root_source depends on the panel
    # user being unable to write here.
    if ! ${H_SUDO} install -d -o root -g root -m 0755 "${HELPER_DIR}" 2>/dev/null; then
        warn "Could not create ${HELPER_DIR} (needs root). The panel still works; re-run this"
        warn "installer as root to place the root-owned components."
        return 0
    fi
    _prepare_root_source

    if _stage="$(stage_root_source tools/panel-helper panel-helper)"; then
        if _estage="$(stage_root_source tools/panel_helper_entry.py panel-helper-entry)" \
           && install_helper_code "${_stage}" "${_estage}"; then
            HELPER_OK=1
            ok "Privileged helper installed at ${HELPER_DST} (run from root's bytecode)"
        elif ${H_SUDO} install -o root -g root -m 0755 "${_stage}" "${HELPER_DST}" 2>/dev/null; then
            # The whole helper at the path sudo runs, as before the entry existed. Its code file
            # goes too: the code file's presence is what says "the entry runs this" to every reader.
            ${H_SUDO} rm -f "${HELPER_CODE}" "${HELPER_CODE}c" 2>/dev/null || true
            HELPER_OK=1
            ok "Privileged helper installed at ${HELPER_DST}"
        else
            # Not fatal. ssh_manager.run_privileged falls back to the pre-helper path when the
            # helper is absent, so the panel keeps working — it just does not get the narrower
            # call path yet.
            warn "Could not install/refresh the privileged helper (needs root). The panel still"
            warn "works; re-run this installer as root to place the current one."
        fi
        ${H_SUDO} rm -f "${_stage}" ${_estage:+"${_estage}"} 2>/dev/null || true
    else
        warn "Could not read tools/panel-helper from the repository — the helper was NOT refreshed."
    fi

    # The release key updates are checked against (_release_key_file), root-owned beside the
    # helper and from the same source. A commit that changes it was itself verified with the key
    # already here (root_source_commit), so this is how a new key arrives. A failure keeps the one
    # in place.
    if _stage="$(stage_panel_file "${RELEASE_SIGNERS}" "${RELEASE_SIGNERS}")"; then
        if ${H_SUDO} install -o root -g root -m 0644 "${_stage}" "${HELPER_DIR}/${RELEASE_SIGNERS}" 2>/dev/null; then
            ok "Release key installed at ${HELPER_DIR}/${RELEASE_SIGNERS}"
        else
            warn "Could not install the release key at ${HELPER_DIR}/${RELEASE_SIGNERS}; the one in place stays."
        fi
        ${H_SUDO} rm -f "${_stage}" 2>/dev/null || true
    else
        warn "Could not read ${RELEASE_SIGNERS} from the repository — the release key was NOT refreshed."
    fi

    # db_maintenance.py is installed ROOT-OWNED beside the helper, and panel.conf records the one
    # path it needs. Both are placed HERE and nowhere else — there is deliberately no verb that
    # copies them, because "install this file from the panel's directory and run it as root later"
    # is the same hole the helper exists to close.
    #
    # Why a second copy at all: the offline database repair runs as root, and the version in the
    # checkout is owned by the panel user and rewritten by `git pull` on every self-update. Root
    # executing it — or the checkout's venv interpreter — would make the boundary decorative. The
    # helper runs THIS copy with the SYSTEM python instead.
    # panel.conf is written HERE, not inside the db_maintenance branch below, because it is the
    # only record of WHERE this install lives and three separate things read it: the helper, the
    # uninstaller's shared-ownership check, and recover.sh. It used to be written only when
    # db_maintenance.py had been staged AND installed — but install_recovery_command is
    # independent of both, so a host where that staging failed got the root-owned recovery tool
    # and the documented `linuxgsm-panel-recover` symlink with NOTHING recording the directory
    # they are meant to operate on. The lockout remedy then answered "Couldn't find a LinuxGSM
    # Panel install on this host". Recording the path costs nothing and does not depend on any
    # file having been copied.
    CONF_OK=0
    # Read BEFORE the rewrite below: an unset PANEL_TAILSCALE_SSH keeps what this file recorded.
    local _ts_ssh_why=""
    read -r TS_SSH_CHOICE _ts_ssh_why <<< "$(_r25a_tailscale_ssh_choice "${PANEL_CONF}")" || true
    [[ "${TS_SSH_CHOICE:-}" == "yes" ]] || TS_SSH_CHOICE=no
    # And the root cron choice, before the rewrite: an unset PANEL_ROOT_CRON keeps what was recorded.
    local _rc_why=""
    read -r ROOT_CRON_CHOICE _rc_why <<< "$(_d1_root_cron_choice "${PANEL_CONF}")" || true
    [[ "${ROOT_CRON_CHOICE:-}" == "yes" ]] || ROOT_CRON_CHOICE=no
    # And the Let's Encrypt names the helper may copy: an unset PANEL_TLS_LE_NAMES keeps the record.
    TLS_LE_NAMES="$(_b1_tls_le_names_choice "${PANEL_CONF}")" || TLS_LE_NAMES=""
    # Likewise read before the rewrite: an update keeps the recorded port unless it may take a new one.
    local _panel_port_rec=""
    _panel_port_rec="$(_r25j_panel_port_to_record "${PANEL_CONF}")" || _panel_port_rec=""
    printf 'db_path=%s\ndata_dir=%s\npanel_dir=%s\ntailscale_ssh=%s\npanel_port=%s\nlocal_grant=%s\nroot_cron=%s\ntls_le_names=%s\n' \
        "${PANEL_DIR}/data/panel.db" "${PANEL_DIR}/data" "${PANEL_DIR}" "${TS_SSH_CHOICE}" \
        "${_panel_port_rec}" "${LOCAL_GRANT_CHOICE}" "${ROOT_CRON_CHOICE}" "${TLS_LE_NAMES}" \
        | ${H_SUDO} tee "${PANEL_CONF}" >/dev/null 2>&1 \
        && ${H_SUDO} chmod 0644 "${PANEL_CONF}" 2>/dev/null \
        && ${H_SUDO} chown root:root "${PANEL_CONF}" 2>/dev/null && CONF_OK=1
    if [[ "${CONF_OK}" -eq 1 ]] && [[ -z "${_panel_port_rec}" ]]; then
        warn "Could not record the panel's port for the privileged helper (another account is"
        warn "listening on the port in config.json), so it will not publish the panel over Tailscale."
    fi
    if [[ "${CONF_OK}" -eq 1 ]]; then
        if [[ "${_ts_ssh_why}" == "running" ]]; then
            ok "Tailscale SSH is already on here, so it stays allowed: recorded that the panel may turn it on (PANEL_TAILSCALE_SSH=0 to refuse)"
        elif [[ "${TS_SSH_CHOICE}" == "yes" ]]; then
            ok "Tailscale SSH: the panel may turn it on for this host (PANEL_TAILSCALE_SSH=0 to refuse)"
        else
            info "Tailscale SSH: the panel will not turn it on for this host (PANEL_TAILSCALE_SSH=1 to allow)"
        fi
        if [[ "${ROOT_CRON_CHOICE}" == "yes" ]]; then
            ok "Root's crontab: the panel owner's root cron page may change it on this host (PANEL_ROOT_CRON=0 to close it)"
        else
            info "Root's crontab: closed to the panel on this host (PANEL_ROOT_CRON=1 to open it to the owner's root cron page)"
        fi
        if [[ -n "${TLS_LE_NAMES}" ]]; then
            ok "Let's Encrypt: the panel may load the certificate(s) ${TLS_LE_NAMES} (PANEL_TLS_LE_NAMES=none to close)"
        else
            info "Let's Encrypt: no certificate is open to the panel (PANEL_TLS_LE_NAMES=<name> to allow one)"
        fi
    fi

    if _stage="$(stage_panel_file db_maintenance.py db_maintenance.py)"; then
        if ${H_SUDO} install -o root -g root -m 0755 "${_stage}" "${DBM_DST}" 2>/dev/null; then
            ${H_SUDO} rm -f "${_stage}" 2>/dev/null || true
            INST_OK=0
            # The installer itself, root-owned, for the same reason: the self-update runs it as
            # root, and the copy in the checkout is panel-writable.
            if ! _istage="$(stage_root_source install.sh install.sh)"; then
                # The documented quick install is `curl -fsSL … | bash`, where there may be no
                # install.sh in the checkout yet. Fall back to the script actually running — the
                # shebang test below is what stops that being /usr/bin/bash.
                _istage=""
                if [[ -f "${SCRIPT_PATH}" ]]; then
                    _istage="${HELPER_DIR}/.stage-install.sh"
                    ${H_SUDO} cp -- "${SCRIPT_PATH}" "${_istage}" 2>/dev/null || _istage=""
                fi
            fi
            if [[ -n "${_istage}" ]] && head -n1 "${_istage}" | grep -q '^#!.*sh'; then
                ${H_SUDO} install -o root -g root -m 0755 "${_istage}" "${INSTALLER_DST}" 2>/dev/null && INST_OK=1
            else
                warn "Could not find this installer to copy root-owned — skipping."
            fi
            [[ -n "${_istage}" ]] && ${H_SUDO} rm -f "${_istage}" 2>/dev/null || true
            # ALL THREE, not just db_maintenance. The grant below is documented as meaning "every
            # root-owned piece is in place … the helper, db_maintenance, and the root-owned
            # installer", and this flag is what it reads.
            if [[ "${CONF_OK}" -eq 1 ]] && [[ "${INST_OK}" -eq 1 ]]; then
                ROOT_TOOLS_OK=1
                ok "Offline DB repair installed root-owned at ${DBM_DST}"
            else
                warn "db_maintenance is in place but panel.conf or the root-owned installer is not."
                warn "Keeping the existing sudoers grant until a re-run as root places all three."
            fi
        else
            ${H_SUDO} rm -f "${_stage}" 2>/dev/null || true
            warn "Could not install the root-owned db_maintenance copy (needs root)."
            warn "The panel falls back to the pre-helper repair path until you re-run this as root."
        fi
    else
        warn "Could not read db_maintenance.py from the repository — it was NOT refreshed."
    fi
    # A fresh install staged the helper from root's own checkout; record where that is on the trusted
    # branch, so the panel cannot ask root to go back below it (the update path records it inside
    # root_source_commit).
    [[ "${HELPER_OK}" -eq 1 ]] && _record_own_source_floor
    return 0
}

# ── gamedig, from the pinned lockfile ──────────────────────────────────────────────────────────
# gamedig was `npm install -g --ignore-scripts gamedig@5`, here and from a weekly root cron: whatever
# 5.x release and whatever versions of its ~50 floating dependencies the registry served, fetched
# by root and run hourly as every game account. It is installed from tools/gamedig/package-lock.json
# now, by tools/gamedig/install-gamedig.sh (its header has the layout): `npm ci`, which checks every
# package against the lockfile's sha512, into a staging directory, switched to only once it runs.
#
# Root runs that script, so its three files are root-owned pieces like the helper, and come from
# the same place: stage_root_source, i.e. root's own source, never the checkout the panel user can
# write. Hence AFTER install_root_tools (the update path's first gamedig step ran before fetch_code
# and would have read the OLD checkout's lockfile), and hence the same origin gate. All three or
# none: a new lockfile beside an old package.json is a tree npm ci refuses. Best-effort: a failure
# leaves player queries on whatever gamedig the host already had, which the script never touches
# until a new tree runs.
GAMEDIG_DIR="${HELPER_DIR}/gamedig"
GAMEDIG_FILES=(package.json package-lock.json install-gamedig.sh)
install_gamedig() {
    if [[ "${ORIGIN_TRUSTED:-1}" -ne 1 ]]; then
        warn "Leaving gamedig as it is — its lockfile would have come from an untrusted origin."
        return 0
    fi
    H_SUDO=""; [[ "$(id -u)" -ne 0 ]] && H_SUDO="sudo"
    local f mode out line bad=""
    if ! ${H_SUDO} install -d -o root -g root -m 0755 "${HELPER_DIR}" "${GAMEDIG_DIR}" 2>/dev/null; then
        warn "Could not create ${GAMEDIG_DIR} (needs root) — gamedig was not installed."
        return 0
    fi
    _prepare_root_source
    for f in "${GAMEDIG_FILES[@]}"; do
        stage_root_source "tools/gamedig/${f}" "gamedig-${f}" >/dev/null || { bad="${f}"; break; }
    done
    # Installed under a temporary name first, and renamed into place only once all three are there.
    if [[ -z "${bad}" ]]; then
        for f in "${GAMEDIG_FILES[@]}"; do
            mode=0644; [[ "${f}" = "install-gamedig.sh" ]] && mode=0755
            ${H_SUDO} install -o root -g root -m "${mode}" "${HELPER_DIR}/.stage-gamedig-${f}" \
                "${GAMEDIG_DIR}/.new-${f}" 2>/dev/null || { bad="${f}"; break; }
        done
    fi
    if [[ -z "${bad}" ]]; then
        for f in "${GAMEDIG_FILES[@]}"; do
            ${H_SUDO} mv -f "${GAMEDIG_DIR}/.new-${f}" "${GAMEDIG_DIR}/${f}" 2>/dev/null \
                || { bad="${f}"; break; }
        done
    fi
    for f in "${GAMEDIG_FILES[@]}"; do
        ${H_SUDO} rm -f "${HELPER_DIR}/.stage-gamedig-${f}" "${GAMEDIG_DIR}/.new-${f}" 2>/dev/null || true
    done
    if [[ -n "${bad}" ]]; then
        warn "Could not place tools/gamedig/${bad} root-owned in ${GAMEDIG_DIR} — gamedig was NOT"
        warn "refreshed, and keeps whatever this host already had."
        return 0
    fi
    info "Installing gamedig from its pinned lockfile…"
    local gd_rc=0
    out="$(${H_SUDO} "${GAMEDIG_DIR}/install-gamedig.sh" 2>&1)" || gd_rc=$?
    if [[ "${gd_rc}" -eq 0 ]]; then
        line="${out##*$'\n'}"
        ok "${line#install-gamedig: }"
    elif [[ "${gd_rc}" -eq 2 ]]; then
        # Installed and linked; a gamedig command someone else put there was left as it is.
        printf '%s\n' "${out}" | grep -F 'left ' | while IFS= read -r line; do warn "  ${line}"; done
        warn "gamedig was installed from its lockfile, but the command above is not the panel's and"
        warn "was left in place. Remove it and re-run this to have the panel's gamedig there too."
    else
        printf '%s\n' "${out}" | tail -n 4 | while IFS= read -r line; do warn "  ${line}"; done
        warn "gamedig could not be installed from its lockfile — player counts and lists use the"
        warn "gamedig this host already had, if any. The weekly check retries; so does re-running this."
    fi
    return 0
}

# The breached-password list new passwords are screened against (panel/core/breached_passwords.py,
# which pins the same URL and SHA-256): SecLists' 100k-most-used-passwords-NCSC.txt (MIT), at a
# fixed commit, into data/. Fetched only when the file there is missing or not the pinned one, so a
# current host downloads nothing. A download that fails, or that does not hash to the pin, is
# reported and changes nothing: the panel skips that step while the file is missing, and the next
# update tries again. Never a reason to stop an install or an update.
#
# AS THE OWNER of PANEL_DIR when that is not root, for choose_and_record_port's reasons: data/ is
# the panel user's, and root writing a fixed name there follows a link the panel user planted. The
# script also refuses links itself and writes through an O_EXCL temp file renamed into place.
PW_LIST_COMMIT="1a7bb9127eca9e6ff2fc0301c597fe6e16a0cb56"
PW_LIST_URL="https://raw.githubusercontent.com/danielmiessler/SecLists/${PW_LIST_COMMIT}/Passwords/Common-Credentials/100k-most-used-passwords-NCSC.txt"
PW_LIST_SHA256="c2e5696882c603b76bb67a47ee970897e5a76fc4c3f5547abe3d0ca340c576e0"
ensure_password_list() {
    local as_owner="" owner="" rc=0
    if [[ "$(id -u)" -eq 0 ]]; then
        owner="$(_r42i_tree_owner)"
        [[ "${owner}" != "root" ]] && as_owner="sudo -u ${owner}"
    fi
    (cd / && ${as_owner} python3 -I - "${PANEL_DIR}/data" "${PW_LIST_URL}" "${PW_LIST_SHA256}" <<'PWLIST_PY') || rc=$?
import hashlib, os, sys, tempfile, urllib.request
data, url, pin = sys.argv[1:4]
dest, cap = os.path.join(data, "common-passwords-100k.txt"), 2 * 1024 * 1024


def digest_of(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as fh:
        return hashlib.sha256(fh.read(cap + 1)).hexdigest()


if digest_of(dest) == pin:
    sys.exit(0)
try:
    req = urllib.request.Request(url, headers={"User-Agent": "linuxgsm-panel"})
    with urllib.request.urlopen(req, timeout=30) as resp:  # nosec B310 - fixed https URL
        raw = resp.read(cap + 1)
except Exception:
    sys.exit(3)
if hashlib.sha256(raw).hexdigest() != pin:
    sys.exit(4)
os.makedirs(data, mode=0o700, exist_ok=True)
fd, tmp = tempfile.mkstemp(dir=data, prefix=".pwlist.")
try:
    with os.fdopen(fd, "wb") as fh:
        fh.write(raw)
    os.replace(tmp, dest)
except BaseException:
    os.unlink(tmp)
    raise
sys.exit(2)
PWLIST_PY
    case "${rc}" in
        0) ;;
        2) ok "Breached-password list downloaded (SHA-256 verified)" ;;
        4) warn "The breached-password list did not match its pinned SHA-256 and was not saved."
           warn "New passwords are still checked against the built-in list." ;;
        *) warn "Could not download the breached-password list. New passwords are still checked"
           warn "against the built-in list; the next update tries again." ;;
    esac
    return 0
}

# ── The sudoers grant ──────────────────────────────────────────────────────────────────────
# NARROW when every root-owned piece is in place, because only then does the panel have a way to
# do its privileged work without a general shell: the helper for the verb table, the root-owned
# db_maintenance for the offline repair, and the root-owned installer for self-update. All three
# are placed by install_root_tools, as root — never by the panel.
#
# WIDE otherwise. A host that has the new code but could not place those still falls back to
# `sudo bash -c '<verb rendered as text>'`, and narrowing under it would break every privileged
# action rather than secure anything.
#
# Note what is NOT permitted even in the narrow form: no systemd-run, no bash, no tailscale, no
# sudo -u. Each of those was a call site once, and each is a verb now — a sudoers rule for any of
# them would be equivalent to NOPASSWD:ALL, because they all run whatever you hand them.
#
# Called from the update path as well as the fresh one, so a host that has now received the
# root-owned pieces actually gets its grant narrowed instead of keeping the wide one forever.
# Is every root-owned piece actually in place, root-owned, RIGHT NOW? This asks about the
# INSTALLED state, not about whether this run managed to refresh it — two different questions, and
# only the second one is answerable by the panel user.
#
# install_root_tools used to set HELPER_OK from `[ -f "${PANEL_DIR}/tools/panel-helper" ]`, a path
# the panel user owns. Deleting that file — and making the deletion survive `git reset --hard` with
# `git update-index --skip-worktree` — zeroed the flag, and write_sudoers_grant then replaced the
# narrow rule with NOPASSWD:ALL. The untrusted side could widen its own sudo grant by removing a
# file it owned. What the grant actually depends on is whether the helper root will execute EXISTS,
# so read that instead, and never widen while it does.
root_tools_present() {
    local f
    for f in "${HELPER_DST:-}" "${DBM_DST:-}" "${INSTALLER_DST:-}" "${PANEL_CONF:-}"; do
        [[ -n "${f}" ]] && [[ -f "${f}" ]] || return 1
        [[ "$(stat -c '%U' "${f}" 2>/dev/null)" = "root" ]] || return 1
    done
    return 0
}

# Can this account already reach root by itself? Echoes yes / no / unknown.
#
# Its own function so it can be driven by a test: it is a security decision inside a loop over
# /home, and a check that can only run against the real /home on a real host is a check nothing
# exercises. tests/unit/part06.py lifts it out of this file and runs it with a shimmed `sudo`.
#
# UNKNOWN is a third answer on purpose, and the caller treats it as "do not enrol". Every ambiguous
# reply used to mean "no sudo rights, safe to enrol": `sudo -l -U <unknown account>` prints
# "sudo: unknown user ..." and exits 0, sudo missing or erroring prints nothing, and the phrase
# being matched is NLS-translated so a non-English host answers in its own language. The group is a
# GRANT — the panel's sudoers line says it may BECOME any member — so enrolling an account that can
# already run sudo turns that narrow grant into NOPASSWD:ALL with one extra hop.
#
# LC_ALL=C so the two phrases are the English ones sudo compiles in.
#
# The GROUP test is not only about sudo. docker, lxd, incus-admin and libvirt reach root through
# their daemon (`docker run -v /:/host`), disk through the raw block device, staff through
# /usr/local, which root runs from. adm and shadow read logs and password hashes. None of these
# needs a sudoers entry, so `sudo -l -U` reports the account as "not allowed" and it was enrolled:
# the one-hop NOPASSWD:ALL this function exists to prevent. The list is the helper's
# NEVER_ENROL_GROUPS and privileged.py's _NEVER_A_CONTENT_GROUP, all three one set (a unit gate);
# the helper's comment says why incus, microk8s, lpadmin, kmem, src, systemd-journal, syslog and
# ssl-cert joined it.
#
# When the root-owned helper is installed, IT answers — the same verdict that decides every other
# enrolment (panel-helper's _escalation_verdict). Two deciders drifted: this one ran `sudo -l`, the
# helper parsed the policy, and an account one would enrol the other took back. The helper's answer
# covers what `sudo -l` did — it asks every sudo on the host when rules come from LDAP or SSSD —
# and it says "unknown" rather than "yes" when it cannot tell, which the caller must not treat as
# a reason to take a membership back. Without the helper (it is placed before this runs, so only a
# failed placement), the old test stands.
can_already_sudo() {
    _cas_user="$1"
    _cas_groups="sudo|admin|wheel|root|adm|shadow|docker|lxd|disk|staff|incus-admin|libvirt|incus|microk8s|snap_microk8s|lpadmin|kmem|src|systemd-journal|syslog|ssl-cert"
    if id -nG "${_cas_user}" 2>/dev/null | tr " " "\n" | grep -qxE "${_cas_groups}"; then
        echo yes; return 0
    fi
    if [[ -f "${HELPER_DIR}/panel-helper" ]]; then
        # Root runs the root-owned copy it installed — never the checkout's — and asks one question.
        # -I (isolated): no cwd on sys.path and no PYTHON* variables. A self-update runs this from
        # the panel's own checkout, and `python3 -` puts that directory first on the import path,
        # so a glob.py planted there ran as root the moment the helper imported glob.
        # The helper's code: beside the entry when split (install_helper_code), else the file itself.
        local _cas_code="${HELPER_DIR}/panel-helper"
        [[ -f "${HELPER_DIR}/panel-helper-code.py" ]] && _cas_code="${HELPER_DIR}/panel-helper-code.py"
        case "$(python3 -I - "${_cas_code}" "${_cas_user}" 2>/dev/null <<'CAS_PY' || true
import importlib.machinery, importlib.util, sys
loader = importlib.machinery.SourceFileLoader("panel_helper", sys.argv[1])
helper = importlib.util.module_from_spec(importlib.util.spec_from_loader("panel_helper", loader))
loader.exec_module(helper)
print(helper._escalation_verdict(sys.argv[2])[0])
CAS_PY
)" in
            yes) echo yes ;;
            no)  echo no ;;
            *)   echo unknown ;;
        esac
        return 0
    fi
    # EVERY sudo present, as the helper asks them: on Ubuntu 26.04 `sudo` is sudo-rs, which never
    # reads LDAP or SSSD rules and answers "not allowed" for an account classic sudo (beside it as
    # sudo.ws) takes to root through them. Any "yes" is yes; "no" only when every one said no.
    local _cas_sudo _cas_out _cas_ans=""
    for _cas_sudo in "${SUDO_WS:-/usr/bin/sudo.ws}" sudo; do
        command -v "${_cas_sudo}" >/dev/null 2>&1 || continue
        _cas_out="$(LC_ALL=C "${_cas_sudo}" -l -U "${_cas_user}" 2>&1)" || true
        case "${_cas_out}" in
            *"may run the following"*)    echo yes; return 0 ;;
            *"not allowed to run sudo"*)  _cas_ans="${_cas_ans:-no}" ;;
            *)                            _cas_ans=unknown ;;
        esac
    done
    echo "${_cas_ans:-unknown}"
}

# Why `$1` may NOT join GAME_GROUP, as one printable line; nothing when it may. The root-owned
# helper's _enrolment_refusal answers, so the installer and the gameuser-group verb apply one rule
# (see sync_game_user_group). Fails closed: no helper, or a helper that does not answer, is a
# reason, never an empty line.
enrolment_refusal() {
    local out=""
    if [[ ! -f "${HELPER_DIR}/panel-helper" ]]; then
        echo "the root-owned helper that checks game accounts is not installed"
        return 0
    fi
    # -I and from /, for the reason can_already_sudo gives. The reason is printed on root's
    # terminal, so only printable characters of it are. The `cd` is in a subshell of its own:
    # bash (5.2) will not parse `$(cd / && cmd <<EOF || ...` — the here-document and the `||`
    # after an `&&` list inside a command substitution is a syntax error there.
    local code="${HELPER_DIR}/panel-helper"     # the helper's code, as can_already_sudo reads it
    [[ -f "${HELPER_DIR}/panel-helper-code.py" ]] && code="${HELPER_DIR}/panel-helper-code.py"
    out="$( (cd / && python3 -I - "${code}" "$1" 2>/dev/null) <<'ER_PY' || echo "?"
import importlib.machinery, importlib.util, sys
loader = importlib.machinery.SourceFileLoader("panel_helper", sys.argv[1])
helper = importlib.util.module_from_spec(importlib.util.spec_from_loader("panel_helper", loader))
loader.exec_module(helper)
print("ok:" + helper._enrolment_refusal(sys.argv[2]))
ER_PY
)"
    case "${out}" in
        "ok:") return 0 ;;
        ok:*) printf '%s\n' "${out#ok:}" | head -n 1 | tr -cd '[:print:]\n' ;;
        *) echo "the helper could not check it" ;;
    esac
}

# Every account the panel DRIVES — a game instance's user, the shared GMod content user — joins
# GAME_GROUP, which the narrow grant's second line names. Idempotent, and run on updates too, so an
# existing host picks up its accounts the first time it takes this version.
#
# The rule for "is this a game account" is deliberately a property of the HOME DIRECTORY, not a uid
# range: a LinuxGSM instance (lgsm/config-lgsm) or a Steam content tree (serverfiles). A human's
# account has neither, and must not end up here — the group is a grant, and adding a person to it
# would let the panel become them.
sync_game_user_group() {
    [[ "${RUN_AS_ROOT}" -eq 1 ]] || return 0
    groupadd -f "${GAME_GROUP}" >/dev/null 2>&1 || {
        warn "Could not create group '${GAME_GROUP}'; game accounts stay outside the grant."
        return 0
    }
    _joined=0
    for _gh in /home/*; do
        [[ -d "${_gh}" ]] || continue
        _gu="$(basename "${_gh}")"
        [[ "${_gu}" = "${PANEL_USER}" ]] && continue
        { [[ -d "${_gh}/lgsm/config-lgsm" ]] || [[ -d "${_gh}/serverfiles" ]]; } || continue
        id "${_gu}" >/dev/null 2>&1 || continue
        # NEVER enrol an account that can already escalate. The grant says the panel may BECOME a
        # member, so a member who can run sudo makes it NOPASSWD:ALL with one extra hop. Running
        # LinuxGSM under your own sudo-capable account is an ordinary setup — it is what LinuxGSM's
        # own docs show, and the panel's discovery imports exactly those — so this is a likely
        # account to meet here, not an unlikely one.
        case "$(can_already_sudo "${_gu}")" in
            yes)
                # "Already has sudo" and "is already enrolled" are two different accounts, and this
                # branch used to tell both of them the same thing. It runs BEFORE the membership
                # test below, and only ever `continue`d — so an account enrolled while it had no
                # sudo and since given some (`usermod -aG sudo steam` for an afternoon's
                # maintenance, left in place) kept its GAME_GROUP membership on every later run
                # while being told "Not enrolling" and "The panel will not be able to manage that
                # account's servers". Both sentences were false for it: it WAS enrolled, the panel
                # could still become it, and from there `sudo -i` reaches root — the exact
                # escalation the note above names. The one line that should have made the operator
                # act read as reassurance instead. So ask the membership question here, and take
                # the grant back rather than describing a state that is not this host's.
                if id -nG "${_gu}" 2>/dev/null | tr ' ' '\n' | grep -qx "${GAME_GROUP}"; then
                    if gpasswd -d "${_gu}" "${GAME_GROUP}" >/dev/null 2>&1; then
                        warn "Removed '${_gu}' from ${GAME_GROUP}: it can now reach root (sudo, or a"
                        warn "  group such as docker), which would make the panel's grant a path to"
                        warn "  root. The panel can no longer manage that account's servers on this host."
                    else
                        warn "'${_gu}' is in ${GAME_GROUP} AND can reach root (sudo, or a group such as"
                        warn "  docker), so the panel's grant is a path to root, and the membership could"
                        warn "  not be removed. Run:"
                        warn "    gpasswd -d ${_gu} ${GAME_GROUP}"
                    fi
                else
                    warn "Not enrolling '${_gu}' in ${GAME_GROUP}: it can already reach root (sudo,"
                    warn "  or a group such as docker)."
                    warn "  The panel will not be able to manage that account's servers on this host."
                fi
                continue ;;
            no)
                : ;;   # a definite no — safe to enrol
            *)
                warn "Not enrolling '${_gu}' in ${GAME_GROUP}: could not determine whether it can"
                warn "  already use sudo, and this check has to fail closed."
                continue ;;
        esac
        if id -nG "${_gu}" 2>/dev/null | tr ' ' '\n' | grep -qx "${GAME_GROUP}"; then
            continue
        fi
        # "Cannot reach root" is not "is a game account", and the group is a grant to BECOME its
        # members. The marker test above is a home-directory test only, so a service account, or a
        # person's login that happened to hold a serverfiles/ directory, was enrolled on that alone.
        # Ask the helper the whole question the gameuser-group verb asks (_enrolment_refusal: an
        # ordinary uid, only ordinary groups, not the panel's own account, and the install in its
        # own home, read without following links). No helper to ask, no enrolment: this runs only
        # under the narrow grant, which is written only when the helper is in place.
        _why="$(enrolment_refusal "${_gu}")"
        if [[ -n "${_why}" ]]; then
            warn "Not enrolling '${_gu}' in ${GAME_GROUP}: ${_why}"
            continue
        fi
        if usermod -aG "${GAME_GROUP}" "${_gu}" >/dev/null 2>&1; then
            _joined=$((_joined + 1))
        fi
    done
    if [[ "${_joined}" -gt 0 ]]; then
        ok "Added ${_joined} game account(s) to '${GAME_GROUP}'"
    fi
    return 0
}

# ── Optional: sudo in the host terminal, with a password ───────────────────────────────────────
# Off by default. `PANEL_TERMINAL_SUDO=1 ./install.sh` turns it on, `=0` turns it off, and leaving
# it UNSET changes nothing — so an update neither grants this behind the operator's back nor takes
# away a grant they asked for.
#
# Its own file, never /etc/sudoers.d/linuxgsm-panel: the main grant is rewritten from scratch on
# every install and self-update, and the gates on that narrow rule are worth keeping exactly as
# strict as they are.
#
# The `00-` prefix is load-bearing, not decoration. sudo reads /etc/sudoers.d in LEXICAL order and
# the LAST matching rule wins, so a general `ALL=(ALL) ALL` in a file sorting after
# `linuxgsm-panel` overrides the narrow grant's NOPASSWD line for the helper — and then every
# privileged action the panel takes sits waiting for a password that nothing can type. Measured on
# a real host: `sudo -n <helper>` went from succeeding to "a password is required" purely from the
# filename. Sorting first leaves the narrow NOPASSWD rules as the last match for the helper, while
# everything else still prompts.
#
# NOT NOPASSWD, and that is the entire difference. The note at the top of this file argues that a
# sudoers rule permitting a shell is equivalent to NOPASSWD:ALL — true of a passwordless rule, and
# not true of this one: a compromised panel holds no secret that this line turns into root.
#
# What it DOES weaken is worth saying plainly, because it is not obvious: the operator types that
# password into a terminal the panel is rendering. A panel that is already compromised can read it
# as it is typed. This is strictly weaker than the same sudo over real SSH, and it is the reason
# this is opt-in rather than the default.
write_terminal_sudo_grant() {
    [[ "${RUN_AS_ROOT}" -eq 1 ]] || return 0
    _tsudo_f=/etc/sudoers.d/00-linuxgsm-panel-terminal
    # No root grant on this host (local_grant=no) means none at all: this file goes too, and
    # PANEL_TERMINAL_SUDO=1 cannot bring it back on its own.
    if [[ "${LOCAL_GRANT_CHOICE:-yes}" == "no" ]]; then
        if [[ -f "${_tsudo_f}" ]]; then
            rm -f "${_tsudo_f}"
            ok "Host-terminal sudo disabled (removed ${_tsudo_f}): local_grant=no"
        fi
        case "${PANEL_TERMINAL_SUDO:-}" in
            1|yes|true) warn "PANEL_TERMINAL_SUDO=1 ignored: this host keeps no sudo grant for the panel (local_grant=no; PANEL_LOCAL_GRANT=1 changes that)." ;;
        esac
        return 0
    fi
    case "${PANEL_TERMINAL_SUDO:-}" in
        1|yes|true)
            ;;
        0|no|false)
            if [[ -f "${_tsudo_f}" ]]; then
                rm -f "${_tsudo_f}"
                ok "Host-terminal sudo disabled (removed ${_tsudo_f})"
            fi
            return 0
            ;;
        *)
            # Unset: leave the host exactly as it is, and say which way that is.
            [[ -f "${_tsudo_f}" ]] && info "Host-terminal sudo is enabled (${_tsudo_f})"
            return 0
            ;;
    esac
    echo "${PANEL_USER} ALL=(ALL) ALL" > "${_tsudo_f}"
    chmod 440 "${_tsudo_f}"
    visudo -cf "${_tsudo_f}" >/dev/null \
        || { rm -f "${_tsudo_f}"; die "terminal sudoers entry invalid"; }
    ok "Host-terminal sudo enabled: ${PANEL_USER} may run any command, after entering a password"
    # A --system account has no password at all, so sudo would prompt for one that can never be
    # given and the feature would look broken rather than absent. Check, and say what to run.
    case "$(passwd -S "${PANEL_USER}" 2>/dev/null | awk '{print $2}')" in
        P)  ;;
        *)  warn "  '${PANEL_USER}' has no password set, so that sudo can never succeed."
            warn "  Set one with:  passwd ${PANEL_USER}"
            ;;
    esac
}

# Tailscale on the panel's own host is changed only through the helper's verbs now (Connect, Serve,
# Tailscale SSH on and off): the helper can refuse what it should, such as an `up` that would move a
# host already in a tailnet into another one. Earlier panels made their own account the Tailscale
# "operator" instead, and an operator writes to tailscaled with no sudo and no helper, so it could
# do exactly that, or turn Tailscale SSH on — root logins by some other tailnet's rules, round the
# narrow grant. Taken back here, on a fresh install and on every update (the panel also does it at
# start, for an update run by an older copy of this script). Only when the operator IS the panel's
# account: an operator someone chose for their own login is theirs. No sudo is needed for either
# half: prefs answer any local account, and an account that is the operator may clear itself.
release_tailscale_operator() {
    command -v tailscale >/dev/null 2>&1 || return 0
    local _rto_cur=""
    _rto_cur="$(LC_ALL=C.UTF-8 timeout 10 tailscale debug prefs 2>/dev/null \
        | python3 -I -c 'import json,sys;print(json.load(sys.stdin).get("OperatorUser") or "")' \
        2>/dev/null)" || return 0
    [[ -n "${_rto_cur}" && "${_rto_cur}" == "${PANEL_USER}" ]] || return 0
    if LC_ALL=C.UTF-8 timeout 10 tailscale set --operator= >/dev/null 2>&1; then
        ok "The panel's account is no longer the Tailscale operator (the panel changes Tailscale through its helper)"
        # Per-user: the panel's account IS the operator's own login, so they just lost the role.
        # Say it now, not only in the README: their own `tailscale serve` starts asking for sudo.
        [[ "${RUN_AS_ROOT}" -eq 1 ]] || warn "This is a per-user install, so that account is your own login: your own \`tailscale serve\` and \`tailscale set\` now need sudo (an operator can move this host to another tailnet and turn on Tailscale SSH without root)."
    else
        warn "Could not take the Tailscale operator role back from '${PANEL_USER}'. Run:  sudo tailscale set --operator="
    fi
    return 0
}

write_sudoers_grant() {
    [[ "${RUN_AS_ROOT}" -eq 1 ]] || return 0
    # The operator chose no root grant on this host (PANEL_LOCAL_GRANT=0, recorded in panel.conf as
    # local_grant=no; see _r39d_local_grant_choice): take the file away if it is there, never write
    # it, and say so on every run, so a host with no grant never reads as one that merely kept it.
    if [[ "${LOCAL_GRANT_CHOICE:-yes}" == "no" ]]; then
        if [[ -e /etc/sudoers.d/linuxgsm-panel ]]; then
            rm -f /etc/sudoers.d/linuxgsm-panel
            ok "Removed /etc/sudoers.d/linuxgsm-panel (PANEL_LOCAL_GRANT=0)"
        fi
        info "sudo grant: none on this host (local_grant=no): the panel manages remote servers only, and"
        info "  Update, backup restore and the database repair are run as root over SSH. To put the grant"
        info "  back:  cd / && sudo PANEL_LOCAL_GRANT=1 bash ${HELPER_DIR}/install.sh"
        return 0
    fi
    if { [[ "${HELPER_OK}" -eq 1 ]] && [[ "${ROOT_TOOLS_OK}" -eq 1 ]]; } || root_tools_present; then
        sync_game_user_group
        # TWO lines, and the split is the whole point. Root is reachable only by running the
        # root-owned helper, which validates every argument against its own table. Becoming a GAME
        # account needs no helper — the panel does it for the file browser, the GMod content
        # mounts, the cron writers and the install flows, about 45 call sites — so it is granted
        # directly, but only for accounts in GAME_GROUP. `sudo -u root` stays refused.
        #
        # And a THIRD line, first: the environment the helper starts with is this file's to fix,
        # not the host's. Nothing here said env_reset or secure_path, so the helper ran as root
        # with whatever the host's global Defaults allowed through — Debian and Ubuntu ship both,
        # but an image or an operator that relaxed them (`Defaults !env_reset`, an env_keep for a
        # proxy, a secure_path with /usr/local/bin first) relaxed them for the privilege boundary
        # too, and the helper's shebang used to ask that PATH for python3. A Defaults entry scoped
        # to the command wins over the user and global ones for this command alone; measured with
        # sudo 1.9.15, a `Defaults:<user> !env_reset, !secure_path` beside it still gives the
        # helper a reset environment and exactly this PATH. It is rewritten on every run, like the
        # two grants, so an existing host picks it up on its next update.
        {
            echo "Defaults!${HELPER_DST} env_reset, secure_path=\"${HELPER_SECURE_PATH}\""
            echo "${PANEL_USER} ALL=(root) NOPASSWD: ${HELPER_DST}"
            echo "${PANEL_USER} ALL=(%${GAME_GROUP}) NOPASSWD: ALL"
        } > /etc/sudoers.d/linuxgsm-panel
        SUDO_SCOPE="narrow (panel-helper for root; game accounts in ${GAME_GROUP})"
    else
        echo "${PANEL_USER} ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/linuxgsm-panel
        SUDO_SCOPE="WIDE (NOPASSWD:ALL) — the root-owned helper pieces are not all installed"
        warn "  (Reached only when the root-owned pieces are genuinely absent from ${HELPER_DIR:-/usr/local/lib/linuxgsm-panel};"
        warn "   a failure to REFRESH them no longer widens a grant that is already narrow.)"
    fi
    chmod 440 /etc/sudoers.d/linuxgsm-panel
    # A sudo that cannot parse the Defaults line must not cost the panel its grant. sudo-rs before
    # 0.2.4 (Ubuntu 24.04's opt-in sudo-rs package, if an operator made it the system visudo) has no
    # command-scoped Defaults of any kind, so its `visudo -c` rejects the whole file, and the check
    # below used to delete the grant and die — every privileged panel action then failed. There is
    # no other spelling such a sudo accepts, so try once more with the two grants alone. The line
    # stays on every sudo that takes it (classic, and sudo-rs 0.2.4+). The narrow branch only: the
    # wide grant has no Defaults line to drop.
    _sudoers_scoped_dropped=0
    case "${SUDO_SCOPE}" in
        narrow*)
            if ! visudo -cf /etc/sudoers.d/linuxgsm-panel >/dev/null 2>&1; then
                # Removed first: it is mode 0440 now, which root writes through but nothing else does.
                rm -f /etc/sudoers.d/linuxgsm-panel
                {
                    echo "${PANEL_USER} ALL=(root) NOPASSWD: ${HELPER_DST}"
                    echo "${PANEL_USER} ALL=(%${GAME_GROUP}) NOPASSWD: ALL"
                } > /etc/sudoers.d/linuxgsm-panel
                chmod 440 /etc/sudoers.d/linuxgsm-panel
                _sudoers_scoped_dropped=1
            fi
            ;;
    esac
    visudo -cf /etc/sudoers.d/linuxgsm-panel >/dev/null \
        || { rm -f /etc/sudoers.d/linuxgsm-panel
             # Name the damage. This `rm` has just taken the panel's sudo grant away, and the
             # window handler that now catches this die goes on to restore the code and report
             # "the panel has been restarted on <version>" — true, and reassuring, and silent
             # about the one thing that changed for the worse. A panel running without its grant
             # fails every privileged action with no clue why.
             die "sudoers entry invalid — the grant at /etc/sudoers.d/linuxgsm-panel has been REMOVED,
     so the panel's privileged actions (firewall, service control, game accounts) will fail until it
     is rewritten. Re-run this installer once the cause is fixed."; }
    # Reached only when the two-grant file passed where the three-line one did not. Say what was
    # given up: the helper's own PATH from sudo. What still holds: the helper is named by its
    # absolute path, its shebang is /usr/bin/python3 -I, and it replaces its own environment and
    # PATH before any verb runs, so a relaxed host policy reaches less than it would have without
    # those — but this file no longer decides it.
    if [[ "${_sudoers_scoped_dropped}" -eq 1 ]]; then
        warn "This host's sudo does not accept the helper's command-scoped Defaults line (sudo-rs before"
        warn "  0.2.4 has none), so ${HELPER_DST} is granted without it: sudo starts the helper with this"
        warn "  host's own env_reset and secure_path settings instead of the panel's fixed ones. The helper"
        warn "  still resets its own environment and PATH at start-up. Upgrade sudo (sudo-rs 0.2.4 or newer)"
        warn "  and re-run this installer to put the line back."
    fi
    # Say which one loudly when it is the wide one. This runs on updates now, so a host that was
    # narrow and could not place the helper this time gets its grant widened again — a real
    # security downgrade, and it should not slide past in a wall of green ticks.
    case "${SUDO_SCOPE}" in narrow*) _narrow=1 ;; *) _narrow=0 ;; esac
    if [[ "${_narrow}" -eq 1 ]]; then
        ok "sudo grant: ${SUDO_SCOPE}"
    else
        warn "sudo grant: ${SUDO_SCOPE}"
        warn "  The panel falls back to the pre-helper path, which needs the wide grant to work."
        warn "  Re-run this installer as root once the helper can be placed to narrow it again."
    fi
}

# ── A by-hand update of a panel that tracks another branch ──────────────────────────────────────
# The panel's "Switch branch" passes PANEL_BRANCH to the run it starts and records the branch in
# config.json as panel_branch. A by-hand run (the root update the banner and recover.sh prescribe)
# names no branch, so it took main's signed tip while config.json went on naming the other one: the
# panel then offered that branch's tip again (its next Update moved the code back) or, with that tip
# unsigned, offered nothing at all, main's releases included.
#
# Root never takes the branch FROM config.json: that file is the panel's, and the branch decides
# what root verifies its own pieces against. It only stops, before anything is fetched or changed,
# and names both ways on: stay on that branch by naming it, or switch the panel back first. Prints
# the branch config.json names when it is not TRUSTED_BRANCH and this run named none, else nothing.
# A run the panel started always passes its own PANEL_BRANCH, so this is for by-hand runs only.
_r39d_tracked_branch() {
    [[ -z "${PANEL_SELF_UPDATE:-}" ]] || return 0
    [[ -z "${PANEL_BRANCH:-}" ]] || return 0
    [[ -f "${PANEL_DIR}/data/config.json" ]] || return 0
    local _b=""
    _b="$(_owner_read "${PANEL_DIR}/data/config.json" | python3 -I -c '
import json, sys
c = json.load(sys.stdin)
b = c.get("panel_branch") if isinstance(c, dict) else None
print(b.strip() if isinstance(b, str) else "")' 2>/dev/null)" || _b=""
    [[ -n "${_b}" ]] && [[ "${_b}" != "${TRUSTED_BRANCH}" ]] || return 0
    printf '%s' "${_b}"
}

# ── One installer at a time ──
# Two runs at once (the panel's Update and a person over SSH, say) stop, replace and restart the same
# service and folder under each other, and a rollback of one restores a snapshot the other took half-way.
# So the first one takes a lock, and a second one stops, having changed nothing. It never waits: a panel's
# update that waited would run later, on a decision made before. In /run, which only root writes, 0600: any
# account that could open the file could hold it for good. A per-user install's is that account's own.
INSTALL_LOCK="/run/linuxgsm-panel-install.lock"
if [[ "${RUN_AS_ROOT}" -ne 1 ]]; then
    INSTALL_LOCK="/run/user/$(id -u)/linuxgsm-panel-install.lock"
    [[ -w "${INSTALL_LOCK%/*}" ]] || INSTALL_LOCK="${HOME}/.linuxgsm-panel-install.lock"
fi

# When process $1 started (field 22 of its stat, after its name): with the pid, it names one process.
_proc_start() {
    local _s
    _s="$(cat "/proc/$1/stat" 2>/dev/null)" || return 1
    read -ra _s <<< "${_s##*) }"
    printf '%s' "${_s[19]:-}"
}

# Is process $1 one this run was started from (this script calling itself)?
_proc_above() {
    local _p=$$
    while [[ "${_p}" =~ ^[0-9]+$ ]] && [[ "${_p}" -gt 1 ]]; do
        _p="$(sed -n 's/^PPid:[[:space:]]*//p' "/proc/${_p}/status" 2>/dev/null)" || return 1
        [[ "${_p}" != "$1" ]] || return 0
    done
    return 1
}

_take_install_lock() {
    local _me _pid="" _start="" _try _fd=""
    _me="$$ $(_proc_start "$$" || true)"
    (umask 077; : >> "${INSTALL_LOCK}") 2>/dev/null || true
    if ! command -v flock >/dev/null 2>&1 || [[ ! -w "${INSTALL_LOCK}" ]] || ! exec {_fd}>>"${INSTALL_LOCK}"; then
        warn "Could not lock ${INSTALL_LOCK}: make sure no other install or update runs at the same time."
        return 0
    fi
    if ! flock -n "${_fd}"; then
        # Held: by the run it names, or by something that run started and left behind. Read again before the
        # second is believed: a run that took the lock this instant has not written its name yet.
        for _try in 1 2 3; do
            read -r _pid _start < "${INSTALL_LOCK}" || true
            if [[ "${_pid}" =~ ^[0-9]+$ ]] && [[ "$(_proc_start "${_pid}" || true)" = "${_start:-none}" ]]; then
                if _proc_above "${_pid}"; then return 0; fi
                die "Another install or update of the panel is already running on this host (process ${_pid}).
     Nothing was changed. Wait for it to finish, then run this again if it is still needed."
            fi
            [[ "${_try}" -eq 3 ]] || sleep 1
        done
    fi
    printf '%s\n' "${_me}" > "${INSTALL_LOCK}" || true
}
_take_install_lock

# ── Is this a fresh install or an update of an existing one? ──
IS_UPDATE=0
if [[ -f "$(panel_file app.py)" ]] && [[ -f "${UNIT_FILE}" ]]; then
    IS_UPDATE=1
fi

# A run the panel started only ever updates the install that is there. Without this, a panel account
# that moved its own folder away after asking for a self-update sent root down the fresh-install path,
# which fetches, builds and runs things in that account's home. A person's run by hand may install.
# (SUDO_UID counts on a root run only: a person installing for themselves may well have used sudo.)
if [[ "${IS_UPDATE}" -eq 0 ]] \
   && { [[ -n "${PANEL_SELF_UPDATE:-}" ]] || { [[ "${RUN_AS_ROOT}" -eq 1 ]] && _panel_started_run; }; }; then
    die "The panel started this update, but there is no complete install at ${PANEL_DIR}
     (its app.py or its service unit ${UNIT_FILE} is missing), so there is nothing to update.
     Nothing was fetched or changed. To install or repair it, run install.sh by hand from a shell on this
     server$([[ "${RUN_AS_ROOT}" -eq 0 ]] || printf ' (as root over SSH, not in the panel terminal)')."
fi

# ═════════════════════════════════════════════════════════
# UPDATE PATH  (safe: snapshot → update → health-check → rollback)
# ═════════════════════════════════════════════════════════
if [[ "${IS_UPDATE}" -eq 1 ]]; then
    # A tree root restored by hand into the panel user's home is given back first: every step below
    # works in it as that account (_r42i_tree_owner).
    if [[ "${RUN_AS_ROOT}" -eq 1 ]] && [[ ! -L "${PANEL_DIR}" ]] \
       && [[ "$(stat -c '%u' -- "${PANEL_DIR}" 2>/dev/null)" = "0" ]] && ! _panel_dir_fixed; then
        _chown_panel_tree || warn "Some files in ${PANEL_DIR} could not be given to ${PANEL_USER}."
    fi
    FROM_VER="$(panel_version)"
    info "Existing install detected at ${PANEL_DIR} (version ${FROM_VER}). Updating…"

    # Before anything is fetched or changed: a by-hand run on a panel switched to another branch
    # (see _r39d_tracked_branch). The name comes from a panel-owned file, so it is printed as a
    # command only when it is a ref this script would itself accept as PANEL_BRANCH.
    _r39d_branch="$(_r39d_tracked_branch)" || _r39d_branch=""
    if [[ -n "${_r39d_branch}" ]]; then
        if printf '%s' "${_r39d_branch}" | grep -Eq '^[A-Za-z0-9._/-]{1,100}$' \
           && [[ "${_r39d_branch#-}" = "${_r39d_branch}" ]] && [[ "${_r39d_branch##*..*}" = "${_r39d_branch}" ]]; then
            if [[ "${RUN_AS_ROOT}" -eq 1 ]]; then
                _r39d_stay="cd / && sudo PANEL_BRANCH=${_r39d_branch} bash ${HELPER_DIR}/install.sh"
            else
                _r39d_stay="PANEL_BRANCH=${_r39d_branch} bash ${PANEL_DIR}/install.sh"
            fi
        else
            _r39d_branch="(a name this installer will not use)"
            _r39d_stay="switch the panel to the branch you want first"
        fi
        die "This panel tracks the branch ${_r39d_branch} (its Switch branch setting), and this run names no
     branch, so it would move the code to ${TRUSTED_BRANCH} while the panel goes on tracking ${_r39d_branch}.
     To update that branch:  ${_r39d_stay}
     To go back to ${TRUSTED_BRANCH}:    switch the panel to ${TRUSTED_BRANCH} with Switch branch first, then run this again.
     Nothing was changed."
    fi

    # Ensure Node.js + npm on the host regardless of whether there's an update to apply, so a
    # plain `install.sh` run also fixes a missing/old install (idempotent + best-effort). gamedig
    # itself waits for install_gamedig, below: this runs before fetch_code, on the OLD checkout.
    ensure_nodejs
    ensure_fail2ban   # backfill fail2ban on existing installs so the panel-login jail can come up

    # Decide whether there's anything to do BEFORE snapshotting or touching the service — a
    # no-op update shouldn't burn a snapshot (disk + gzip CPU) or blink the panel. This only
    # fetches; the working tree stays untouched until fetch_code below.
    CURRENT_SHA=""; TARGET_SHA=""; RESOLVE_ERR=""
    if ! resolve_update_target; then
        [[ -n "${RESOLVE_ERR}" ]] \
            || RESOLVE_ERR="Couldn't reach the update source (offline, or a private repo without credentials)."
        die "${RESOLVE_ERR}
     Nothing was changed."
    fi
    # A venv left behind by an OS release upgrade is the other thing a current checkout can need:
    # the panel cannot start, and this branch used to exit before the only step that rebuilds it.
    # Take the full path instead, for its snapshot, health check and rollback.
    if [[ -n "${CURRENT_SHA}" ]] && [[ "${CURRENT_SHA}" = "${TARGET_SHA}" ]] && _venv_stale; then
        info "The code is current, but ${VENV_STALE_WHY}. Rebuilding it through the full update."
    fi
    if [[ -n "${CURRENT_SHA}" ]] && [[ "${CURRENT_SHA}" = "${TARGET_SHA}" ]] && ! _venv_stale; then
        # Nothing to FETCH is not nothing to DO. The root-owned pieces and the sudoers grant live
        # outside the checkout, so they can be stale or missing while the code is perfectly current
        # — and this branch used to `exit 0` before reaching either of them.
        #
        # That made the remedy this script prints ("re-run this installer as root once the helper
        # can be placed to narrow it again") a no-op on any host whose code was already up to date,
        # which is most of them by the time an operator gets round to it. It also stranded every
        # host that took new code by another route — the panel's own self-update, or a plain
        # `git pull` — with an old helper and an old grant: new verbs answered "unknown verb", and
        # the grant naming the game-user group was never written, so the panel could not manage a
        # single server while reporting itself up to date.
        #
        # All three are idempotent and cheap: the helper is re-staged (see stage_root_source for
        # where root takes it from — as root, never the panel-owned checkout itself), the grant
        # is rewritten and re-validated with visudo, and the group sync is `groupadd -f` plus an
        # append-only `usermod -aG`. So do them, then report.
        check_origin_trusted
        install_root_tools
        [[ "${ORIGIN_TRUSTED}" -eq 1 ]] && write_sudoers_grant
        write_terminal_sudo_grant
        release_tailscale_operator
        # And the recovery command, which was the one root-owned piece this branch backfilled
        # everything EXCEPT. /usr/local/bin/linuxgsm-panel-recover lives outside the checkout and
        # has exactly the staleness this branch exists for — an install that took new code by
        # another route, or from a version that predates install_recovery_command, has current code
        # and no recovery command. It is also what this installer prints as THE lockout remedy
        # ("Forgot the admin password? … sudo linuxgsm-panel-recover"), so the operator who re-runs
        # the installer to repair a lockout was the one person guaranteed to reach this branch —
        # and got "Already up to date", exit 0, and `command not found` on the very next line they
        # were told to type. It self-gates on ORIGIN_TRUSTED, which check_origin_trusted set above.
        install_recovery_command
        # gamedig is the same kind of piece: root-owned, outside the checkout, and a no-op when
        # its lockfile's tree is already in place.
        install_gamedig
        # The breached-password list is the same: data/ keeps it, fetched only when missing or changed.
        ensure_password_list
        # And the modes in the tree: an earlier update's group-writable code and readable snapshots.
        ensure_tree_modes
        ensure_no_orphan_crontabs
        # And the unit, like every other piece an install puts on the host. Not restarted for it:
        # this branch changes nothing that is running, so a new unit applies at the next restart.
        ensure_service_unit
        if [[ "${UNIT_CHANGED:-0}" -eq 1 ]]; then
            svc daemon-reload || true
            ok "Service unit refreshed (${UNIT_FILE}); it applies the next time the panel restarts"
        fi
        # A hold is NOT "up to date": the pinned commit was not installed (see update_noop_line).
        update_noop_line
        exit 0
    fi

    BACKUP_ROOT="${PANEL_DIR}/data/.backups"
    STAMP="$(date +%Y%m%d-%H%M%S)"
    BACKUP="${BACKUP_ROOT}/${STAMP}"
    # The scheme the panel answers on BEFORE the update, read while it still runs ([1/6] stops it):
    # the HTTPS hint after the update is news only if this was not https already. Read here, above
    # the TREE_SUDO block: part12 lifts TREE_SUDO="" to the [1/6] banner whole and runs it as root.
    PRE_SCHEME="$(panel_scheme_now)"
    # Every snapshot, and every rollback, works INSIDE data/.backups and PANEL_DIR — both the panel
    # user's on every update after the first. They ran as root: `mkdir -p` and a `> code.tgz`
    # redirect followed a link the panel user had put at data/.backups or at the stamp (STAMP is a
    # clock reading, so the name is predictable), which had root create and truncate a file of the
    # panel's choosing; the snapshot tar read the tree as root, so a hard link there put a root-only
    # file into an archive the panel can read; and the rollback's `find -exec rm -rf` and `tar -x`
    # ran as root in a tree the panel can rearrange while they run, where tar writes through a
    # directory swapped for a link. TREE_SUDO runs each of those steps as the tree's OWNER instead
    # (from "/", which the owner can always enter), so the kernel refuses anything the panel user
    # could not have done itself. Empty when this is not root, or root owns the tree (a per-user
    # install, or a tree of root's nobody else can swap): the step then runs as before.
    TREE_SUDO=""
    if [[ "$(id -u)" -eq 0 ]]; then
        _tree_owner="$(_r42i_tree_owner)"
        [[ "${_tree_owner}" != "root" ]] && TREE_SUDO="sudo -u ${_tree_owner} env -C /"
    fi
    snapshot_service_unit
    info "[1/6] Snapshotting current version + database → ${BACKUP}"
    # umask 077 inside the owner's own shell: sudo's PAM session hands the owner 0002 (see
    # ensure_tree_modes), and a snapshot holds the database with the key that decrypts it.
    ${TREE_SUDO:-} sh -c 'umask 077 && mkdir -p -- "$1"' sh "${BACKUP}"
    # Compressor: pigz (parallel gzip) when present — ~3.5x faster than gzip on a multi-core box for
    # the same size — else gzip -1 (fastest single-core). The level barely matters here: the payload
    # is mostly already-compressed data (git packs + screenshots), so we pick speed. pigz/gzip both
    # emit a standard .tgz, so rollback (tar -xzf) reads old + new snapshots.
    if command -v pigz >/dev/null 2>&1; then SNAP_GZ="pigz -6"; else SNAP_GZ="gzip -1"; fi
    # Snapshot the code (minus venv/data) so we can restore the exact prior version…
    # --ignore-failed-read: a file the snapshot can't read (e.g. a root-owned Tailscale cert KEY that
    # landed in the panel dir at mode 600) must NEVER abort the whole update — plain tar would exit 2
    # here and `set -o pipefail` would kill the update. `|| true` also absorbs a compressor hiccup;
    # then we VERIFY the archive is non-empty, so a GENUINE failure (disk full, etc.) still aborts
    # cleanly with a clear message instead of a cryptic exit code. Read as the owner (TREE_SUDO),
    # a root-only file in the tree is exactly such an unreadable file: it is left out of the
    # snapshot, which is the point — the panel can read the archive, so root must not put into it
    # what the panel could not read itself (a hard link to /etc/shadow, say).
    ${TREE_SUDO:-} tar -C "${PANEL_DIR}" --ignore-failed-read --exclude=./venv --exclude=./data -cf - . 2>/dev/null | ${SNAP_GZ} | ${TREE_SUDO:-} sh -c 'umask 077 && exec tee -- "$1" >/dev/null' sh "${BACKUP}/code.tgz" || true
    # `-s` only asks whether it is non-empty, and the failure this check names by name — the disk
    # filling mid-write — produces a TRUNCATED archive, which is non-empty. It passed, and the
    # rollback below then wiped PANEL_DIR and fed the truncated stream to tar. `tar -tz` reads the
    # whole thing: it fails on a broken gzip stream and on a truncated member, which is the actual
    # question ("can this be unpacked again?").
    #
    # "Can it be unpacked" is still not "is anything IN it", and both matter when this archive is
    # the only surviving copy: the rollback wipes data/ before unpacking it. `printf '' | gzip -1`
    # is a 20-byte file, so `-s` is true, and GNU tar reads it happily and lists zero members, so
    # `-tz` is true as well — an empty snapshot would print "Snapshot saved" and restore nothing.
    # So COUNT the members. `wc -l` and not `head -1`, which would SIGPIPE tar and (under
    # pipefail, set at the top of this file) read as a broken archive; and the count comes from
    # the same pipeline whose status still has to be 0, because a TRUNCATED archive lists the
    # members it got to before tar failed. One line on purpose: tests/unit/part06.py extracts this
    # function by line and executes it, rather than reimplementing what it hopes it says.
    snapshot_ok() { local _n; [[ -s "$1" ]] && _n="$(${TREE_SUDO:-} tar -tzf "$1" 2>/dev/null | wc -l)" && [[ "${_n}" -gt 0 ]]; }
    snapshot_ok "${BACKUP}/code.tgz" || die "Couldn't snapshot the current version (the backup is empty or unreadable) —
     update ABORTED, the panel is unchanged. Check free disk space with 'df -h' and try again."
    # …and the whole data dir (DB + encryption keys + config), since the app runs a
    # startup migration that mutates the DB — we restore this verbatim on rollback.
    #
    # STOP THE PANEL FIRST. This tar used to run against a LIVE database, ten lines before the
    # service was stopped for [2/6]. panel.db is in WAL mode with ~10 daemon threads committing
    # into it continuously, so tar was reading panel.db, panel.db-wal and panel.db-shm as three
    # separate, non-atomic reads while a writer was mid-commit — the archive can hold a main image
    # that does not match its WAL, which SQLite reports on restore as "database disk image is
    # malformed". tar says "file changed as we read it" and exits 1 when that happens, and
    # `2>/dev/null … || true` threw away both the message and the status; snapshot_ok only asks
    # whether the archive UNPACKS, which cannot see an inconsistent database inside it. So the
    # script printed "Snapshot saved" over a torn copy — and this is the ONLY copy of the database
    # on the rollback path, which wipes data/ before unpacking it. Quiescing first costs the
    # seconds the tar takes, and [2/6] below needs the service down anyway.
    svc stop linuxgsm-panel.service || true

    # ── The panel is DOWN from here until [5/6] starts it again ──────────────────────────────
    # Everything in that window can fail — the snapshot, the database maintenance, the fetch, pip
    # — and every one of those failures used to fall straight off the end of the script under
    # `set -e`: service stopped, no rollback, no message. The rollback block at the bottom is
    # reachable only from a FAILED HEALTH CHECK, so it never ran for any of them, and the operator
    # (or the in-panel self-update, which only watches the log) got `=== installer exit 1 ===` and
    # a dead panel with no web UI left to read it from — flatly contradicting the promise at the
    # top of this file that "a broken release can't leave you with a dead panel".
    #
    # This trap owns the window instead. It restores the CODE only when fetch_code has actually
    # replaced the working tree; it deliberately does NOT restore data.tgz, because the new
    # version never started inside this window, so the live database is still the pre-update one
    # and unpacking over it would only risk losing it. Then it starts the service and says what
    # failed and where the snapshot is. It fires for a `die` too — a deliberate exit still leaves
    # the panel stopped, and the recovery is the same — but a die has already explained itself, so
    # the handler drops its own generic sentence and adds only the one thing the die cannot know:
    # that the panel is back up (see die() at the top of this file).
    _CODE_FETCHED=0
    _ABORT_SIG=""
    _update_window_abort() {
        local _rc=$?
        trap - ERR EXIT HUP INT TERM
        # What to call the reason. `$?` is 0 when bash runs an EXIT trap because the script was
        # KILLED, so "(exit 0)" was a false statement in the one message the operator gets: name
        # the signal when there was one, and say nothing at all when there is neither.
        local _why=""
        if [[ -n "${_ABORT_SIG}" ]]; then
            _why=" (killed by ${_ABORT_SIG})"
        elif [[ "${_rc}" -ne 0 ]]; then
            _why=" (exit ${_rc})"
        fi
        # A `die` has already printed an accurate, specific message (see die() at the top), so the
        # generic sentence is skipped — but only that sentence. The RECOVERY below runs for a die
        # exactly as it does for an unexplained abort, because the panel is stopped either way.
        [[ "${_DIE_SAID:-0}" -eq 1 ]] || warn "The update aborted unexpectedly${_why} with the panel stopped."
        # The unpack below runs over an emptied PANEL_DIR, so a failed one (I/O error, a full disk,
        # a damaged archive) leaves no panel to start: said as such, like the health-check
        # rollback's, never "restarted on ${FROM_VER}".
        local _rb_failed=0
        if [[ "${_CODE_FETCHED}" -eq 1 ]] && [[ -f "${BACKUP}/code.tgz" ]]; then
            warn "Putting ${FROM_VER} back from the snapshot…"
            ${TREE_SUDO:-} find "${PANEL_DIR}" -mindepth 1 -maxdepth 1 \
                ! -name data ! -name venv -exec rm -rf {} + 2>/dev/null || true
            if ${TREE_SUDO:-} tar -C "${PANEL_DIR}" -xzf "${BACKUP}/code.tgz"; then
                install_deps || true
            else
                _rb_failed=1
            fi
        fi
        [[ "${RUN_AS_ROOT}" -eq 1 ]] && _chown_panel_tree 2>/dev/null || true
        ensure_tree_modes
        restore_service_unit
        svc daemon-reload || true
        if [[ "${_rb_failed}" -eq 1 ]]; then
            [[ "${_rc}" -ne 0 ]] || _rc=1
            warn "Update ABORTED partway through${_why}, and the snapshot of ${FROM_VER} could not be unpacked.
     ${PANEL_DIR} is INCOMPLETE and the panel will not start. Restore it by hand from:
       ${BACKUP}/code.tgz
     (data/ and venv/ were not touched.)"
            exit "${_rc}"
        fi
        svc start linuxgsm-panel.service || true
        if [[ "${_DIE_SAID:-0}" -eq 1 ]]; then
            # The what and the why are already on screen; add only what the die could not know —
            # that the recovery above has run.
            warn "The panel has been restarted on ${FROM_VER}. Snapshot of this attempt: ${BACKUP}"
            if [[ "${_rc}" -eq 0 ]]; then _rc=1; fi
            exit "${_rc}"
        fi
        die "Update ABORTED partway through${_why} — the panel has been restarted on ${FROM_VER}.
     Snapshot of this attempt: ${BACKUP}"
    }
    # A kill is not an exit status. Catch the signals so the handler can NAME the one that arrived
    # (bash runs the EXIT trap either way, with `$?` still 0), and let the EXIT trap keep doing the
    # single, shared recovery.
    _update_window_signal() { _ABORT_SIG="$1"; exit "$2"; }
    trap '_update_window_signal SIGHUP 129' HUP
    trap '_update_window_signal SIGINT 130' INT
    trap '_update_window_signal SIGTERM 143' TERM
    trap _update_window_abort ERR EXIT

    if [[ -d "${PANEL_DIR}/data" ]]; then
        # Not the breached-password list: ensure_password_list fetches it again by its pin.
        ${TREE_SUDO:-} tar -C "${PANEL_DIR}/data" --ignore-failed-read --exclude=./.backups --exclude=./common-passwords-100k.txt -cf - . 2>/dev/null | ${SNAP_GZ} | ${TREE_SUDO:-} sh -c 'umask 077 && exec tee -- "$1" >/dev/null' sh "${BACKUP}/data.tgz" || true
        # The service is stopped by now, so this die must put it back — the message promises the
        # panel is unchanged, and a panel that is down is not unchanged.
        if ! snapshot_ok "${BACKUP}/data.tgz"; then
            svc start linuxgsm-panel.service || true
            die "Couldn't snapshot the database/config (backup empty or unreadable) — update ABORTED,
     the panel is unchanged and has been restarted on ${FROM_VER}."
        fi
    fi
    ok "Snapshot saved"

    # Database maintenance runs AFTER the snapshot (so nothing here can lose data — the
    # snapshot is the fallback) and with the service STOPPED (VACUUM and any rebuild need
    # exclusive access — the stop now happens up at [1/6], so the snapshot gets a quiesced
    # database too). check -> repair only if needed -> optimize -> re-check. The tool is
    # part of the INSTALLED version, so it's present whenever this newer install.sh runs.
    info "[2/6] Checking + optimising the database…"
    # WHICH python and WHICH script, as root, matters here — this runs at step [2/6], BEFORE any
    # git fetch, so nothing about it is "the new code we just verified". It used to be
    # ${PANEL_DIR}/venv/bin/python3 running ${PANEL_DIR}/db_maintenance.py: an interpreter and a
    # script that both belong to the panel user, executed as root at the panel's own request
    # (panel-self-update runs this installer). That is arbitrary root execution with no update
    # involved at all.
    #
    # The root-owned copy at ${HELPER_DIR}/db_maintenance.py exists for exactly this, and the
    # helper already runs it with the SYSTEM python for exactly this reason. Root uses that pair;
    # an unprivileged (systemd --user) install keeps the checkout copy, where there is no boundary
    # to cross — it is the same account either way.
    DBM_RUN=""
    if [[ "$(id -u)" -eq 0 ]]; then
        [[ -f "/usr/local/lib/linuxgsm-panel/db_maintenance.py" ]] \
            && DBM_RUN="python3 /usr/local/lib/linuxgsm-panel/db_maintenance.py"
    elif [[ -x "${PANEL_DIR}/venv/bin/python3" ]] && [[ -f "$(panel_file db_maintenance.py)" ]]; then
        DBM_RUN="${PANEL_DIR}/venv/bin/python3 $(panel_file db_maintenance.py)"
    fi
    if [[ -n "${DBM_RUN}" ]]; then
        if ${DBM_RUN} update; then
            ok "Database checked"
        else
            _dbrc=$?
            if [[ "${_dbrc}" -eq 2 ]]; then
                warn "The database failed its health check and could not be repaired."
                svc start linuxgsm-panel.service || true
                die "Update ABORTED to protect your data. The panel is UNCHANGED and has been
     restarted on the current version (${FROM_VER}); its database was left exactly as it was
     (a copy of the flagged file is saved alongside it). Repair it from the panel's database
     tools, or restore a backup, then update again.  Snapshot of this attempt: ${BACKUP}"
            fi
            warn "Database maintenance reported a non-fatal issue (rc=${_dbrc}) — continuing."
        fi
    else
        info "  (no root-owned database maintenance tool yet — skipping; this run installs one)"
    fi

    info "[3/6] Fetching the new version…"
    REQ_BEFORE="$(_deps_digest)"
    fetch_code
    _CODE_FETCHED=1   # from here an abort has to put the old code back, not just restart the service
    TO_VER="$(panel_version)"
    REQ_AFTER="$(_deps_digest)"
    ok "Code updated (${FROM_VER} → ${TO_VER})"
    [[ -z "${UPD_STOP:-}" ]] || warn "That was a release no update may skip. Update once more to install the newest release (${UPD_FINAL:0:10})."

    # Most updates are code-only. Reinstalling deps means pip resolves + may rebuild wheels,
    # which pegs the CPU on a small VPS for no reason. Skip it when requirements.txt and pip's own
    # lockfile are byte-for-byte unchanged (_deps_digest) AND the venv already exists AND it was
    # built for this python3. After an OS release upgrade it was not, and skipping left a panel
    # that cannot start (see _venv_stale).
    info "[4/6] Installing dependencies…"
    if [[ -x "${PANEL_DIR}/venv/bin/python3" ]] && ! _venv_stale \
       && [[ -n "${REQ_BEFORE}" ]] && [[ "${REQ_BEFORE}" = "${REQ_AFTER}" ]]; then
        ok "Dependencies unchanged — skipping pip (nothing to build)"
    else
        install_deps
        ok "Dependencies installed"
    fi
    ensure_password_list   # a no-op while data/ holds the pinned list
    [[ "${RUN_AS_ROOT}" -eq 1 ]] && _chown_panel_tree
    ensure_tree_modes      # what git and pip just wrote, and every snapshot, as the owner

    # Refresh the ROOT-OWNED copies to match the code we just fetched, BEFORE the service comes
    # back up — the new code may call verbs the installed helper does not know yet, and a stale
    # helper answers those with `unknown verb` and no fallback. This is also the only place an
    # existing install's sudoers grant is ever re-evaluated, so a host that first installed before
    # the helper existed gets narrowed here instead of keeping NOPASSWD:ALL indefinitely.
    check_origin_trusted
    install_root_tools
    [[ "${ORIGIN_TRUSTED}" -eq 1 ]] && write_sudoers_grant
    write_terminal_sudo_grant
    release_tailscale_operator

    info "[5/6] Starting the service…"
    ensure_service_unit     # the unit itself, as a fresh install of this version writes it
    [[ "${UNIT_CHANGED:-0}" -eq 1 ]] && ok "Service unit refreshed (${UNIT_FILE})"
    ensure_service_tuning   # refresh the low-priority drop-in (existing installs get it on update)
    ensure_system_tuning    # prefer RAM over swap (applied on update too)
    ensure_needrestart_rule # needrestart leaves the panel's own jobs alone
    svc daemon-reload || true
    svc start linuxgsm-panel.service || true   # it was stopped at [1/6] to quiesce the DB
    # The panel is up again, so the stopped-window trap has nothing left to rescue: hand failures
    # from here on to the health-check/rollback path below, which owns them. A dropped SSH session, Ctrl-C or
    # a stop is held off until that verdict: ending here left a version nobody had checked, with no rollback.
    trap - ERR EXIT
    trap '' HUP INT TERM
    # Ensure the path-independent recovery command exists on existing installs too — including
    # non-root (systemd --user) installs, where writing to /usr/local/bin needs sudo. This used to be
    # root-only, so `--user` installs never got `linuxgsm-panel-recover` (command not found).
    install_recovery_command

    info "[6/6] Verifying the panel came back up…"
    if health_check; then
        ok "Health check passed (HTTP ${HEALTH_CODE}) — now running version ${TO_VER}"
        trap - HUP INT TERM     # the verdict is in: what follows may be interrupted again
        # gamedig once the new version is known to be up: not while the panel is stopped, and not
        # between the restart and the health check either. A new lockfile means an `npm ci`, and
        # in front of the health check it held the verdict — and the rollback of a broken release —
        # for as long as the registry took, while the helper and the Deploy job give the whole
        # installer 30 minutes. gamedig is not something the panel needs in order to start, and a
        # rolled-back update leaves the tree the host already had alone.
        install_gamedig
        # Prune old snapshots, keep the most recent few (see the function for why it is careful).
        _r22a_prune_snapshots
        ensure_no_orphan_crontabs   # crontabs of game accounts removed before uninstall removed them
        echo ""
        ok "Update complete: ${FROM_VER} → ${TO_VER}"
        # If the panel has just switched to HTTPS, say so explicitly: an existing http://
        # bookmark would otherwise fail with ERR_EMPTY_RESPONSE and no explanation.
        _post_update_scheme_hint "${PRE_SCHEME:-unknown}" "${PANEL_SCHEME}"

        # A panel-only update doesn't need a reboot — but if the OS has pending updates,
        # apply them now and reboot (same "bake it in + prove it boots" philosophy as a
        # fresh install). Skipped entirely with PANEL_NO_UPGRADE=1, which the CI auto-deploy
        # sets so it never upgrades/reboots the panel host.
        if [[ "${PANEL_NO_UPGRADE:-0}" != "1" ]] && command -v apt-get >/dev/null 2>&1; then
            UPG_SUDO=""; [[ "$(id -u)" -ne 0 ]] && UPG_SUDO="sudo"
            export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a
            _r30a_apt_ni "${UPG_SUDO}" update -qq || true
            if [[ "$(${UPG_SUDO} apt-get -s full-upgrade 2>/dev/null | grep -c '^Inst ')" -gt 0 ]]; then
                echo ""
                info "System updates are available — applying them now…"
                _r34a_keep_installed
                # Updated only when the upgrade said so, as the fresh path: a refused run printed the
                # warning AND "System updated". A pending reboot is real either way, so that stays.
                _r35a_upg_ok=1
                _r30a_apt_ni "${UPG_SUDO}" -y -o Dpkg::Options::="--force-confold" "${_R34A_KEEP_OPTS[@]}" \
                    full-upgrade || { _r35a_upg_ok=0; warn "Some packages could not be upgraded — continuing."; }
                [[ -z "${_R34A_KEEP_DIR}" ]] || rm -rf -- "${_R34A_KEEP_DIR}"
                _r30a_apt_ni "${UPG_SUDO}" -y autoremove --purge >/dev/null 2>&1 || true
                if [[ ! -f /var/run/reboot-required ]]; then
                    if [[ "${_r35a_upg_ok}" -eq 1 ]]; then
                        ok "System updated — no reboot required."
                    else
                        warn "The OS was not fully updated (see apt's output above); no reboot is pending."
                    fi
                elif [[ "${PANEL_NO_REBOOT:-0}" == "1" ]]; then
                    # The fresh-install path honours it (below), and an operator who set it on an
                    # update was rebooted anyway: PANEL_NO_UPGRADE was this path's only off switch.
                    warn "The update needs a reboot — skipped (PANEL_NO_REBOOT=1). Reboot the host from its"
                    warn "Power card in the panel when it suits: running game servers are stopped cleanly first."
                elif game_sessions_running; then
                    warn "The update needs a reboot, but game servers are running (tmux/screen) —"
                    warn "not rebooting so players aren't dropped. Reboot the host from its Power card in the"
                    warn "panel: running game servers are stopped cleanly first, and its dialog lists which come back."
                else
                    warn "Rebooting to bake in the system update — reconnect in ~1 minute; the panel"
                    warn "restarts automatically. (Press Ctrl-C in the next 15s to skip.)"
                    sleep 15
                    ${UPG_SUDO} reboot
                fi
            else
                ok "System packages already up to date — no reboot needed."
            fi
        fi
        exit 0
    fi

    # ── Health check FAILED → roll back to the snapshot ──
    warn "Health check FAILED (last HTTP status: ${HEALTH_CODE}). Rolling back to ${FROM_VER}…"
    # From here to the restart the panel is part old, part new: a dropped SSH session or a stop of the
    # job that runs this does not cut it off half-way.
    trap '' HUP TERM
    # Stopped before anything is removed. A new version that hangs, or answers 5xx, failed the health
    # check while RUNNING, and so does one that restarts every few seconds: it kept its database open
    # while the files were replaced under it, and what it still wrote (its -wal above all) then lay
    # beside the restored database, which SQLite would read it into.
    svc stop linuxgsm-panel.service || true
    # Restore code (remove tracked files that the new version may have added, then unpack).
    # We only wipe app files, never data/ or venv (venv is rebuilt below anyway).
    ${TREE_SUDO:-} find "${PANEL_DIR}" -mindepth 1 -maxdepth 1 \
        ! -name data ! -name venv -exec rm -rf {} + 2>/dev/null || true
    # Guarded, and it is the reason the guard matters: PANEL_DIR has just been emptied, so an
    # unpack that fails leaves a half-populated install. Bare, `set -e` killed the script right
    # here — past install_deps, past the service restart, and past BOTH die messages below — so
    # the operator (or the in-panel self-update, which only watches the log) got a dead panel and
    # no explanation at all. This says what happened and where the snapshot is.
    if ! ${TREE_SUDO:-} tar -C "${PANEL_DIR}" -xzf "${BACKUP}/code.tgz"; then
        die "Update FAILED, and so did the rollback: the code snapshot could not be unpacked.
     ${PANEL_DIR} is INCOMPLETE and the panel will not start. Restore it by hand from:
       ${BACKUP}/code.tgz
     (data/ and venv/ were not touched.)"
    fi
    if [[ -f "${BACKUP}/data.tgz" ]]; then
        # Not the breached-password list either: data.tgz leaves it out (the snapshot's comment),
        # so wiping it here would leave the panel without it until a later update fetched it.
        # Nor self-update.log: this very run writes it (the helper holds it open), and the snapshot has it
        # as it was at [1/6]. Put back, the update card never saw how the update ended.
        ${TREE_SUDO:-} find "${PANEL_DIR}/data" -mindepth 1 -maxdepth 1 ! -name .backups ! -name common-passwords-100k.txt ! -name self-update.log -exec rm -rf {} + 2>/dev/null || true
        if ! ${TREE_SUDO:-} tar -C "${PANEL_DIR}/data" --exclude=./self-update.log -xzf "${BACKUP}/data.tgz"; then
            die "Update FAILED, and so did the rollback: the data snapshot could not be unpacked.
     ${PANEL_DIR}/data is INCOMPLETE — the database and encryption keys are missing. Restore by hand from:
       ${BACKUP}/data.tgz"
        fi
        # A -wal or -shm that did not come out of the snapshot belongs to another database than the one
        # just restored (a service that could not be stopped writes one at once): never left beside it.
        _rb_names="$(${TREE_SUDO:-} tar -tzf "${BACKUP}/data.tgz" 2>/dev/null)" || _rb_names=""
        for _rb_side in panel.db-wal panel.db-shm; do
            [[ $'\n'"${_rb_names}"$'\n' == *$'\n'"./${_rb_side}"$'\n'* ]] \
                || ${TREE_SUDO:-} rm -f -- "${PANEL_DIR}/data/${_rb_side}" || true
        done
    fi
    install_deps || true
    # A warning, not the end: a chown that fails under `set -e` stopped the script here, with the panel
    # down and neither message below printed.
    if [[ "${RUN_AS_ROOT}" -eq 1 ]]; then
        _chown_panel_tree || warn "Some of the panel's files could not be given back to '${PANEL_USER}' — continuing with the restart."
    fi
    ensure_tree_modes
    restore_service_unit
    svc daemon-reload || true
    svc restart linuxgsm-panel.service || true

    if health_check; then
        ok "Rollback succeeded — the panel is back on the previous version (${FROM_VER}, HTTP ${HEALTH_CODE})."
        echo ""
        die "Update to ${TO_VER} failed its health check and was rolled back. Your panel is unchanged and running.
     Logs from the failed attempt: $([[ "${RUN_AS_ROOT}" -eq 1 ]] && echo 'sudo journalctl -u linuxgsm-panel -n 50' || echo 'journalctl --user -u linuxgsm-panel -n 50')
     Snapshot kept at: ${BACKUP}"
    else
        echo ""
        die "Update FAILED and the automatic rollback could not confirm health either.
     Restore manually from the snapshot at: ${BACKUP}
       (code.tgz + data.tgz — extract over ${PANEL_DIR}, then restart the service)
     Service logs: $([[ "${RUN_AS_ROOT}" -eq 1 ]] && echo 'sudo journalctl -u linuxgsm-panel -n 80' || echo 'journalctl --user -u linuxgsm-panel -n 80')"
    fi
fi

# ═════════════════════════════════════════════════════════
# FRESH INSTALL PATH
# ═════════════════════════════════════════════════════════
if [[ "${RUN_AS_ROOT}" -eq 1 ]]; then
    ok "Installing as dedicated user '${PANEL_USER}' (root will not run the panel)"
else
    ok "Installing for the current user '${PANEL_USER}'"
fi

# ── One-time full OS upgrade (FRESH install only — the update path never reaches here).
# This tool is meant to bring a brand-new VPS up fast, so bring the whole system current
# up front instead of making the operator babysit apt; if the upgrade needs a reboot
# (e.g. a new kernel) we reboot at the very end. Fully non-interactive. Skip it entirely
# with PANEL_NO_UPGRADE=1.
if [[ "${PANEL_NO_UPGRADE:-0}" != "1" ]] && command -v apt-get >/dev/null 2>&1; then
    UPG_SUDO=""; [[ "$(id -u)" -ne 0 ]] && UPG_SUDO="sudo"
    info "Bringing the OS fully up to date (one-time — set PANEL_NO_UPGRADE=1 to skip)…"
    export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a
    _r30a_apt_ni "${UPG_SUDO}" update -qq || true
    _r34a_keep_installed
    # Up to date only when the upgrade said so: a refused run printed the warning AND this.
    if _r30a_apt_ni "${UPG_SUDO}" -y -o Dpkg::Options::="--force-confold" "${_R34A_KEEP_OPTS[@]}" full-upgrade; then
        _r34a_upg_ok=1
    else
        _r34a_upg_ok=0
        warn "Some packages could not be upgraded — continuing with the install."
    fi
    [[ -z "${_R34A_KEEP_DIR}" ]] || rm -rf -- "${_R34A_KEEP_DIR}"
    _r30a_apt_ni "${UPG_SUDO}" -y autoremove --purge >/dev/null 2>&1 || true
    [[ "${_r34a_upg_ok}" -eq 0 ]] || ok "System packages up to date"
fi

# ── Automatic OS security updates (FRESH install only). A panel meant to run
# unattended should keep itself patched, so enable unattended-upgrades by default.
# Idempotent and non-fatal — a problem here must never block the install, and it
# can always be toggled later from the panel's Diagnostics page.
if command -v apt-get >/dev/null 2>&1; then
    AU_SUDO=""; [[ "$(id -u)" -ne 0 ]] && AU_SUDO="sudo"
    info "Enabling automatic security updates (unattended-upgrades)…"
    export DEBIAN_FRONTEND=noninteractive
    _r30a_apt_ni "${AU_SUDO}" install -y unattended-upgrades >/dev/null 2>&1 \
        || warn "Could not install unattended-upgrades — enable it later from the panel."
    if dpkg -s unattended-upgrades >/dev/null 2>&1; then
        # Turn on APT's daily package-list refresh + unattended security upgrade.
        if printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' \
                | ${AU_SUDO} tee /etc/apt/apt.conf.d/20auto-upgrades >/dev/null; then
            ok "Automatic security updates enabled"
        else
            warn "Could not enable automatic security updates — turn it on later from the panel."
        fi
    fi
fi

info "[1/4] Fetching the panel into ${PANEL_DIR}…"
_fresh_fetch

info "[2/4] Creating virtual environment & installing dependencies…"
install_deps
ok "Dependencies installed"
ensure_password_list   # the breached-password list (data/)
ensure_nodejs    # Node.js + npm, for gamedig (install_gamedig, after install_root_tools below)
ensure_fail2ban  # brute-force protection for the panel login (jail is configured by the panel itself)

# Ensure the panel's listen port is free BEFORE the first boot: if 5000 (or a previously
# configured port) is already taken by another service, the panel would fail to bind. Probe
# for a free port and record it in config.json so the service start, the health check, and
# the firewall step below all use the same, working port. (Written as the
# panel's own account on a root install.)
DESIRED_PORT="$(panel_port)"
PANEL_PORT="$(choose_and_record_port "${DESIRED_PORT}")"
_R25J_CHOSEN_PORT="${PANEL_PORT}"
# Empty = the probe found nothing free in the whole range and recorded nothing. Asked only "is it
# the port we wanted?", these two branches could say "a different port" or "it is free" and nothing
# else — so the one outcome where NONE of the three consumers named above would work printed as the
# green tick. Stop here instead: the operator can free a port or pick one, and either beats a
# service that restarts every 5s against an address the installer called free.
if [[ -z "${PANEL_PORT}" ]]; then
    die "No free port found in ${DESIRED_PORT}-$(( DESIRED_PORT + 50 > 65535 ? 65535 : DESIRED_PORT + 50 )).
     Free one of them, or set \"port\" in ${PANEL_DIR}/data/config.json, and re-run."
elif [[ "${PANEL_PORT}" != "${DESIRED_PORT}" ]]; then
    warn "Port ${DESIRED_PORT} is already in use — the panel will use port ${PANEL_PORT} instead."
else
    ok "Port ${PANEL_PORT} is free for the panel"
fi

install_root_tools
install_gamedig   # player queries for game servers on this host; root-owned, like the helper
ensure_no_orphan_crontabs   # crontabs a removed game account left (a reinstall on a used host)

info "[3/4] Registering the service…"
if [[ "${RUN_AS_ROOT}" -eq 1 ]]; then
    # Path-independent recovery command: `sudo linuxgsm-panel-recover` from anywhere. HERE, beside
    # install_root_tools and before the chown below, for the same reason: until _fresh_stage_done root
    # still has its own copy of the checkout, so recover.sh is read straight from it. After that there
    # is only the panel user's, and root would need its own clone to agree — which a tarball, a --src tree with no
    # .git or a local commit, or a host without network never gets, leaving no recovery command.
    install_recovery_command
    _fresh_stage_done   # the root-owned pieces are placed: root's own copy is not needed any more
    # Own everything as the service user, then run a system service AS that user.
    _chown_panel_tree

    # Passwordless sudo so the panel can manage the local host (game-server users,
    # apt, ufw). This is UNRESTRICTED root for the service user — see the trust-model
    # note at the top of this file for why it cannot currently be scoped, and run this installer
    # with PANEL_LOCAL_GRANT=0 if you only manage remotes (write_sudoers_grant then writes none).
    write_sudoers_grant
    write_terminal_sudo_grant

    ensure_service_unit
    systemctl daemon-reload
    systemctl enable --now linuxgsm-panel.service
    SERVICE_HINT="sudo systemctl status linuxgsm-panel"
    LOG_HINT="sudo journalctl -u linuxgsm-panel -f"
    UPDATE_HINT="the panel's Update button, or as root over SSH: cd / && sudo bash ${HELPER_DIR}/install.sh"
else
    ensure_service_unit
    loginctl enable-linger "${PANEL_USER}" >/dev/null 2>&1 || warn "Could not enable linger (panel may not start on boot)."
    systemctl --user daemon-reload
    systemctl --user enable --now linuxgsm-panel.service
    SERVICE_HINT="systemctl --user status linuxgsm-panel"
    LOG_HINT="journalctl --user -u linuxgsm-panel -f"
    UPDATE_HINT="the panel's Update button, or: bash ${PANEL_DIR}/install.sh"
    # Recovery command for --user installs too — this branch is non-root, so sudo writes /usr/local/bin.
    install_recovery_command
fi
ensure_tree_modes                              # no group/world write in the tree (after the chown)
release_tailscale_operator                     # both install kinds; a no-op unless it is the operator
ensure_service_tuning                          # low CPU/IO priority so the panel yields to games
ensure_system_tuning                           # prefer RAM over swap (vm.swappiness)
ensure_needrestart_rule                        # needrestart leaves the panel's own jobs alone
svc restart linuxgsm-panel.service || true     # apply the priority drop-in just written
ok "Service registered and started (running as '${PANEL_USER}')"

info "[4/4] Verifying the panel is up…"
if health_check; then
    ok "Panel is responding (HTTP ${HEALTH_CODE})"
else
    warn "The service was registered but didn't answer on port $(panel_port) yet — check the logs:"
    echo -e "  ${CYAN}${LOG_HINT}${NC}"
fi

echo ""
echo -e "  Status:  ${CYAN}${SERVICE_HINT}${NC}"
echo -e "  Logs:    ${CYAN}${LOG_HINT}${NC}"
# The installer already on the host, never the curl one-liner again: that runs GitHub's installer as
# root, outside the release-signature check an update is held to (docs/README.md, SECURITY.md).
echo -e "  Update:  ${CYAN}${UPDATE_HINT}${NC} (signed releases only; rolls back if the update fails)"
echo ""
# ── Hand the user the real URL(s) to open ──
PORT="$(panel_port)"
SUDO=""; [[ "$(id -u)" -ne 0 ]] && SUDO="sudo"

# The open/closed decision below reads the IPv4 rule, so the address printed must be IPv4 too.
# The host's own public IPv4 first (`hostname -I`, nothing sent): when it has one, no third party
# is told this host exists (OWASP Top 10 Privacy Risks P10). Only behind NAT, where the host holds a
# private address alone and the public one is the router's, is one service asked over IPv4 (-4).
PUBLIC_IP="$(host_addr_fallback public4)"
[[ -n "${PUBLIC_IP}" ]] || PUBLIC_IP="$(curl -4 -fsS --max-time 5 https://api.ipify.org 2>/dev/null \
    || host_addr_fallback)"
# An IPv6-only host's address goes in brackets, or the printed URL (the one carrying the setup
# token) reads the port as part of the address and opens nothing.
[[ "${PUBLIC_IP}" != *:* ]] || PUBLIC_IP="[${PUBLIC_IP}]"

# Tailscale address, only if it's installed AND logged in (MagicDNS name preferred).
TS_ADDR=""
if command -v tailscale >/dev/null 2>&1; then
    TS_DNS="$(tailscale status --json 2>/dev/null | python3 -I -c 'import sys,json;print(json.load(sys.stdin).get("Self",{}).get("DNSName","").rstrip("."))' 2>/dev/null || true)"
    # `|| TS_IP=""`: `tailscale ip` exits 1 when the node is logged out or tailscaled is not running
    # ("no current Tailscale IPs", or no daemon socket), and under pipefail that failed assignment
    # ended the fresh install right here, silently, with the service already up but the setup link,
    # the firewall auto-open and the reboot step never reached. A host with Tailscale installed and
    # not up is ordinary (uninstall.sh leaves it installed), and it simply has no tailnet address.
    TS_IP="$(tailscale ip -4 2>/dev/null | head -1)" || TS_IP=""
    TS_ADDR="${TS_DNS:-${TS_IP}}"
fi

# Firewall state.
#
# ${SUDO} — computed fifteen lines above and not used here. `ufw status` requires uid 0: as an
# ordinary user it writes "ERROR: You need to be root to run this script" to stderr, which the
# 2>/dev/null discarded, and exits non-zero. So on the NON-ROOT install path (the documented
# systemd --user model) all three probes came back empty and all three flags stayed 0 — an empty
# answer read as the fact "ufw is not active".
#
# Both consequences were silent. The auto-open below is gated on UFW_ACTIVE, so the port was never
# opened; and the banner's else branch printed the bare public URL under "Open the panel — the
# first visit runs the setup wizard" with no firewalled caveat. The health check passes either
# way, because it probes 127.0.0.1, so the install reported green while handing the user an
# address their firewall was blocking.
#
# Read ONCE into a variable, too: three separate invocations of a root-only command could disagree
# with each other, and only one of them needs to be right to matter.
UFW_ACTIVE=0; TS_UFW=0; PORT_OPEN=0; UFW_READ=0; PORT_RULED=0
if command -v ufw >/dev/null 2>&1; then
    UFW_STATUS="$(${SUDO} ufw status 2>/dev/null)" || true
    # `ufw status` always prints a "Status:" line when it really ran. Its absence means the command
    # did not answer — which is not the same as "inactive", and must not be reported as one.
    if printf '%s' "${UFW_STATUS}" | grep -q "Status:"; then
        UFW_READ=1
        printf '%s' "${UFW_STATUS}" | grep -q "Status: active" && UFW_ACTIVE=1
        printf '%s' "${UFW_STATUS}" | grep -qi "tailscale0"    && TS_UFW=1
        # Open means open to the PUBLIC — an ALLOW or LIMIT on the port from Anywhere, matched as
        # ufw_port_state matches it on the update path. `grep -w PORT` over the whole status took
        # any rule naming the port for an open one: a Tailscale-only `5000/tcp ALLOW 100.64.0.0/10`,
        # even a DENY. The auto-open below was then skipped, and the banner printed the public
        # address with no "firewalled" caveat while the firewall dropped it.
        # Any OTHER rule for the port (an ALLOW from one range, a DENY, a REJECT) is the operator's
        # choice, and PORT_RULED keeps the auto-open below off it: reading "not public" as "no rule
        # at all" appended `ufw allow` over a tailnet-only rule (opening the admin panel to the
        # internet) or behind a DENY (opening nothing, while saying it had).
        # The IPv4 rule decides, because the address printed is IPv4: a `(v6)` ALLOW left
        # alone read as open. And UFW takes the FIRST matching rule, so an ALLOW listed after a
        # DENY/REJECT from Anywhere opens nothing.
        _ufw_blocked=0
        while IFS= read -r _ufw_line; do
            # A port RANGE or LIST covering the port (`5000:5010/tcp DENY Anywhere`, ufw prints them
            # only with a protocol) is a rule for it too: it set neither flag, so the auto-open
            # appended an ALLOW behind a DENY and printed "Opened". Read as the port itself.
            _ufw_spec="${_ufw_line%%[[:space:]]*}"
            if [[ "${_ufw_spec}" =~ ^[0-9][0-9,:]*/tcp$ ]] && [[ "${_ufw_spec}" == *[,:]* ]]; then
                IFS=, read -r -a _ufw_items <<< "${_ufw_spec%/tcp}"
                for _ufw_item in "${_ufw_items[@]}"; do
                    if { [[ "${_ufw_item}" =~ ^([0-9]+):([0-9]+)$ ]] \
                            && (( PORT >= BASH_REMATCH[1] && PORT <= BASH_REMATCH[2] )); } \
                            || [[ "${_ufw_item}" == "${PORT}" ]]; then
                        _ufw_line="${PORT}/tcp${_ufw_line#"${_ufw_spec}"}"
                        break
                    fi
                done
            fi
            # An OUTBOUND rule (`5000/tcp ALLOW OUT Anywhere`) says nothing about reaching the
            # panel, and counted as the operator's rule: the port was left closed and the banner
            # said a rule "limits" it.
            [[ "${_ufw_line}" =~ ^${PORT}(/tcp)?(\ \(v6\))?[[:space:]]+[A-Z]+[[:space:]]+OUT([[:space:]]|$) ]] && continue
            if [[ "${PORT_OPEN}" -eq 0 ]] \
                    && [[ "${_ufw_line}" =~ ^${PORT}(/tcp)?[[:space:]]+(DENY|REJECT)([[:space:]]+IN)?[[:space:]]+Anywhere ]]; then
                _ufw_blocked=1
            fi
            if [[ "${_ufw_blocked}" -eq 0 ]] \
                    && [[ "${_ufw_line}" =~ ^${PORT}(/tcp)?[[:space:]]+(ALLOW|LIMIT)([[:space:]]+IN)?[[:space:]]+Anywhere ]]; then
                PORT_OPEN=1
            fi
            if [[ "${_ufw_line}" =~ ^${PORT}(/tcp)?(\ \(v6\))?[[:space:]] ]]; then
                PORT_RULED=1
            fi
        done <<< "${UFW_STATUS}"
    fi
fi

# Auto-open the port when Tailscale ISN'T already a way in (not logged in, or UFW
# doesn't allow the tailscale0 interface) — so a plain-IP install just works. If
# Tailscale access is set up we leave the public port closed (more private). Nor when a rule
# for the port is already there: that is the operator's, and it is left as it stands.
if [[ "${UFW_ACTIVE}" -eq 1 ]] && [[ "${PORT_OPEN}" -eq 0 ]] && [[ "${PORT_RULED}" -eq 0 ]] \
        && { [[ -z "${TS_ADDR}" ]] || [[ "${TS_UFW}" -eq 0 ]]; }; then
    if ${SUDO} ufw allow "${PORT}/tcp" >/dev/null 2>&1; then
        PORT_OPEN=1
        ok "Opened ${PORT}/tcp in UFW so the panel is reachable by IP."
    fi
fi

# While the wizard has no administrator, the link carries its one-time setup token (see
# setup_link_token). On an install that is already set up there is none, and this is just the address.
SETUP_TOKEN="$(setup_link_token)"
SETUP_PATH=""
if [[ -n "${SETUP_TOKEN}" ]]; then
    SETUP_PATH="/setup?token=${SETUP_TOKEN}"
    echo -e "${GREEN}Open the panel — this link runs the setup wizard (it carries a one-time setup token):${NC}"
else
    echo -e "${GREEN}Open the panel:${NC}"
fi
[[ -n "${TS_ADDR}" ]] && echo -e "  • Tailscale:  ${CYAN}${PANEL_SCHEME}://${TS_ADDR}:${PORT}${SETUP_PATH}${NC}"
if [[ -n "${PUBLIC_IP}" ]]; then
    if [[ "${UFW_ACTIVE}" -eq 1 ]] && [[ "${PORT_OPEN}" -eq 0 ]] && [[ "${PORT_RULED}" -eq 1 ]]; then
        echo -e "  • Public IP:  ${CYAN}${PANEL_SCHEME}://${PUBLIC_IP}:${PORT}${SETUP_PATH}${NC}  ${YELLOW}(an existing UFW rule limits port ${PORT} — public access is not open)${NC}"
    elif [[ "${UFW_ACTIVE}" -eq 1 ]] && [[ "${PORT_OPEN}" -eq 0 ]]; then
        echo -e "  • Public IP:  ${CYAN}${PANEL_SCHEME}://${PUBLIC_IP}:${PORT}${SETUP_PATH}${NC}  ${YELLOW}(firewalled — run 'ufw allow ${PORT}/tcp' to expose)${NC}"
    elif [[ "${UFW_READ}" -eq 0 ]] && command -v ufw >/dev/null 2>&1; then
        # ufw is installed but would not answer — as an ordinary user it needs root. Say the state
        # is unknown rather than printing the address as though it were reachable: the health check
        # above proves only that the panel answers on 127.0.0.1.
        echo -e "  • Public IP:  ${CYAN}${PANEL_SCHEME}://${PUBLIC_IP}:${PORT}${SETUP_PATH}${NC}  ${YELLOW}(firewall state unknown — check 'sudo ufw status' allows ${PORT}/tcp)${NC}"
    else
        echo -e "  • Public IP:  ${CYAN}${PANEL_SCHEME}://${PUBLIC_IP}:${PORT}${SETUP_PATH}${NC}"
    fi
fi
if [[ -n "${SETUP_TOKEN}" ]]; then
    echo -e "  ${YELLOW}Setup stays locked until that token is shown, so nobody else who reaches the port can${NC}"
    echo -e "  ${YELLOW}create the admin account first. Lost the link? Print it again:${NC}  sudo linuxgsm-panel-recover setup-token"
fi
if [[ "${PANEL_SCHEME}" = "https" ]]; then
    echo ""
    echo -e "  ${YELLOW}Served over HTTPS with a built-in self-signed cert, so your browser will show a${NC}"
    echo -e "  ${YELLOW}one-time \"not private\" warning — click Advanced → Proceed. Set up Tailscale Serve${NC}"
    echo -e "  ${YELLOW}or a domain in the wizard for a trusted cert with no warning.${NC}"
fi
echo ""
warn "The panel binds 0.0.0.0:${PORT}. For real use, put it behind Tailscale Serve (HTTPS,"
warn "no open port needed) from the setup wizard — don't leave the admin panel open to the internet."
echo ""
echo -e "${CYAN}Forgot the admin password?${NC} From a shell on this server (no web login needed):"
# The checkout's recover.sh only for a per-user install, run as its own user. On a root install
# that directory is the panel user's (and its home 0750, so reaching it takes root): the
# alternative had ROOT run recover.sh out of a tree a compromised panel can rewrite — the very
# thing the root-owned copy behind linuxgsm-panel-recover exists to prevent.
if [[ "${RUN_AS_ROOT}" -eq 1 ]]; then
    echo -e "    sudo linuxgsm-panel-recover"
else
    echo -e "    sudo linuxgsm-panel-recover        ${YELLOW}# or: bash $(panel_file recover.sh) reset-password${NC}"
fi
echo ""

# ── Reboot ONLY if an update actually requires one — and NEVER out from under running game
#    servers. A brand-new VPS with a fresh kernel reboots to bake it in and prove it boots cleanly;
#    but if this host is already running game servers (tmux/screen sessions), a reboot would drop
#    the players, so we never do it automatically — we tell you to reboot when they're empty.
#    Skip the reboot entirely with PANEL_NO_UPGRADE=1 or PANEL_NO_REBOOT=1. The panel service is
#    enabled on boot, so it's back at the URL above ~1 minute after any reboot. ──
if [[ "${PANEL_NO_UPGRADE:-0}" != "1" ]] && [[ "${PANEL_NO_REBOOT:-0}" != "1" ]]; then
    RB_SUDO=""; [[ "$(id -u)" -ne 0 ]] && RB_SUDO="sudo"
    if [[ ! -f /var/run/reboot-required ]]; then
        ok "No reboot needed — nothing pending requires one."
    elif game_sessions_running; then
        warn "A system update needs a reboot to finish (e.g. a new kernel), but this host is running"
        warn "game servers (tmux/screen sessions detected) — NOT rebooting so players aren't dropped."
        warn "Reboot it from the panel's Power card: running game servers are stopped cleanly first,"
        warn "and its dialog lists which come back."
    else
        warn "A system update needs a reboot to finish; no game servers are running, so rebooting now"
        warn "to bake it in and confirm a clean boot. Reconnect in ~1 minute; the panel comes back"
        warn "at the URL above. (Press Ctrl-C in the next 15s to skip and reboot yourself later.)"
        sleep 15
        ${RB_SUDO} reboot
    fi
fi
