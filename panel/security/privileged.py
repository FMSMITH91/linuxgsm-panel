"""Privileged operations, expressed as verbs instead of shell strings.

THE PROBLEM THIS IS SOLVING
    The panel escalates local work as `sudo bash -c '<command>'`. A sudoers rule that permits
    /bin/bash is exactly as powerful as NOPASSWD:ALL, so the grant on the panel's own host could
    not be narrowed by editing sudoers — any list containing bash reads as scoped while granting
    identical power. Narrowing it for real means the shell string has to stop crossing the
    privilege boundary at all.

    So each privileged operation is named here, once, as a verb plus already-separated arguments.
    Nothing composes a command string from user input any more; the arguments are passed as argv.

TWO TRANSPORTS, ONE DEFINITION
    A verb has to work against the panel's own host AND against a remote host over SSH, because the
    same call sites serve both:

      local   ->  sudo -n /usr/local/lib/linuxgsm-panel/panel-helper <verb> <args...>
                  No shell. The helper is root-owned, re-validates every argument against its own
                  table, and execs a fixed argv. See tools/panel-helper.

      remote  ->  the same argv, shell-quoted, run over the existing SSH path. A remote host has no
                  helper installed and its sudoers is the operator's business, not the panel's —
                  what this buys there is that the command is built from validated pieces rather
                  than interpolated text.

    The argv is built once, in `_ARGV`, and used for both. The helper keeps its own independent copy
    of the same table on purpose: it must not import panel code (root running panel-writable code
    would defeat the point). tests/unit_test.py asserts the two agree, so they cannot drift.

STATUS
    Every local escalation routes through a verb. On a host where install.sh has placed the three
    root-owned pieces (the helper, db_maintenance.py and the installer itself),
    /etc/sudoers.d/linuxgsm-panel grants exactly one command — the helper — and nothing else.

    Two caveats that are the operator's to know about, not bugs to fix here:

      * A host that has NOT had install.sh run as root since the helper landed keeps the wide grant
        and falls back to `sudo bash -c '<verb rendered as text>'`. Narrowing under that fallback
        would break every privileged action rather than secure anything.
      * The installed helper is refreshed only by install.sh — including on its UPDATE path, which
        is what keeps the verb table in step with the code. The panel cannot refresh it, by design;
        its Diagnostics card reports a mismatch instead.

    SECURITY.md carries the full account, including what deliberately is not narrowed.
"""
import base64
import ipaddress
import json
import os
import pwd
import re
import shlex

from panel import REPO_ROOT
from panel.security import privileged_websites as _pws
from panel.security.journal_forget_sh import account_tmp_sh, orphan_journals_sh

# Root-owned, outside the panel's git checkout. The checkout belongs to the panel user and is
# rewritten by `git pull` on every self-update, so a helper living there would be panel-writable
# by design — and a boundary the untrusted side can edit is not a boundary.
HELPER_PATH = "/usr/local/lib/linuxgsm-panel/panel-helper"

# The bare tool NAME. The helper resolves it to an absolute path from its own fixed
# list; the remote rendering leaves it bare, exactly as the SSH path has always sent it.
UFW = "ufw"
F2B = "fail2ban-client"
SYSTEMCTL = "systemctl"

# The services the panel is allowed to touch, named exhaustively — see tools/panel-helper.
# mariadb and mysql: the database server the Databases code found installed but stopped is started (enabled now)
# from the add-website dialog, by a superadmin; the panel already runs that server's administration as root.
UNITS = ("ssh", "sshd", "ssh.socket", "fail2ban", "whoopsie", "cups", "modemmanager", "unattended-upgrades", "mariadb", "mysql")

# The panel's OWN systemd unit, and the transient-unit runner used to restart it. Deliberately a
# separate constant from UNITS: UNITS is what the panel may start/stop/reload on the host (ssh,
# fail2ban…), and nothing in that set should ever be able to name the panel's own service. This one
# is reachable through exactly one verb, panel-restart, which takes a bounded delay and nothing else.
PANEL_UNIT = "linuxgsm-panel.service"
SYSTEMD_RUN = "systemd-run"

APT = "apt-get"
# dpkg's conflict answers, fixed rather than passed in: keep a config file the operator has edited,
# take the package default for one they have not — see tools/panel-helper.
APT_CONFOLD = ["-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"]
# Verbs that need DEBIAN_FRONTEND=noninteractive so apt never blocks on a prompt nobody can answer.
NONINTERACTIVE = {"apt-full-upgrade", "apt-upgrade", "apt-install", "apt-install-minimal"}
# steamcmd and libstdc++5:i386 are in multiverse; the rest of the game deps in universe.
REPOS = ("universe", "multiverse")

# Log sources. The panel reads exactly these, so they are named here and the caller passes a NAME —
# never a unit and never a path.
JOURNAL_UNITS = {
    "ssh": ("ssh", "sshd"),       # Debian/Ubuntu call it ssh, others sshd; the panel wants both
    "fail2ban": ("fail2ban",),
    "panel": ("linuxgsm-panel",),
}
# Sources read by FIELD MATCH rather than by unit, for the debug report: the panel unit's own
# output without the three lines every sudo call writes there (panel-own), and those sudo lines
# alone (panel-sudo), so the report's window is the panel's lines and not its privileged calls.
# The terms are systemd's add_matches_for_unit for linuxgsm-panel.service, with the service's own
# term narrowed to its stdout/journal output and its syslog lines at critical or worse. Every
# branch has a term that is sparse on its own (PANEL_IDENT, PRIORITY 0-2, ...), or journalctl
# re-walks it once per line printed -- see tools/panel-helper.
_PANEL_SVC = "linuxgsm-panel.service"
# What systemd names the unit's stdout lines: the basename of install.sh's ExecStart program.
PANEL_IDENT = "python"
JOURNAL_MATCHES = {
    "panel-own": ("_SYSTEMD_UNIT=" + _PANEL_SVC, "_TRANSPORT=stdout", "_TRANSPORT=journal",
                  "SYSLOG_IDENTIFIER=" + PANEL_IDENT, "+",
                  "_SYSTEMD_UNIT=" + _PANEL_SVC, "_TRANSPORT=syslog", "PRIORITY=0", "PRIORITY=1",
                  "PRIORITY=2", "+",
                  "MESSAGE_ID=fc2e22bc6ee647b6b90729ab34a250b1", "_UID=0", "COREDUMP_UNIT=" + _PANEL_SVC,
                  "+", "_PID=1", "UNIT=" + _PANEL_SVC, "+", "_UID=0", "OBJECT_SYSTEMD_UNIT=" + _PANEL_SVC),
    "panel-sudo": ("_SYSTEMD_UNIT=" + _PANEL_SVC, "SYSLOG_IDENTIFIER=sudo"),
}
# How far back a field-match source reads, FORWARD from there, with `--lines=+N` (the oldest N of
# the window): the only form that is bounded whatever the journal's size — see tools/panel-helper.
JOURNAL_SINCE = {"panel-own": "-24h", "panel-sudo": "-1h"}
JOURNAL_SOURCES = tuple(sorted(set(JOURNAL_UNITS) | set(JOURNAL_MATCHES)))


def journal_argv(source, lines):
    """The journalctl argv for one journal SOURCE name and a line count (already validated)."""
    if source in JOURNAL_MATCHES:
        return (["journalctl", "--no-pager", "-q", "--since=" + JOURNAL_SINCE[source],
                 "--lines=+" + lines] + list(JOURNAL_MATCHES[source]))
    return (["journalctl"] + [x for u in JOURNAL_UNITS[source] for x in ("-u", u)]
            + ["--no-pager", "-n", lines])


# cron's execution log is matched by COMM, not by unit — see tools/panel-helper.
CRON_JOURNAL_SINCE = "-14 days"
# journal-cron-account: one account's lines in ONE SPAN of that window, newest first, read until this
# many of them have been seen or for this many seconds, and only lines up to this long. All mirror
# tools/panel-helper, which explains the spans.
CRON_JOURNAL_SPANS = {"hour": ("-1h", None), "day": ("-24h", "-1h"), "fortnight": (CRON_JOURNAL_SINCE, "-24h")}
CRON_JOURNAL_MATCHES = 800
CRON_JOURNAL_LINE_MAX = 4096
CRON_JOURNAL_BUDGET = 3


def cron_journal_account_argv(span):
    """The journalctl argv for journal-cron-account: cron's lines in one span, newest first."""
    since, until = CRON_JOURNAL_SPANS[span]
    return (["journalctl", "-r", "SYSLOG_IDENTIFIER=CRON", "_UID=0", "--since", since] + (["--until", until] if until else [])
            + ["-o", "short-unix", "--no-pager"])


LOG_FILES = {
    "fail2ban": "/var/log/fail2ban.log",
    "auth": "/var/log/auth.log",
}
OS_UPDATE_LOG = "/run/panel-os-update.log"

# Linux user names the panel may act on. Deliberately narrower than useradd itself accepts: it must
# start with a letter or underscore and hold only [A-Za-z0-9._-], so it can never be an option
# (-o, --system), a path fragment (., ..), or empty. This one validator is what makes the home
# directory safe to CONSTRUCT below rather than accept.
USERNAME_RE = r"[A-Za-z_][A-Za-z0-9._-]{0,31}"
HOME_ROOT = "/home"

# The sshd drop-in the panel manages, and the snapshot kept beside it during a port change. The
# snapshot deliberately does not end in ".conf" — sshd_config.d is included as "*.conf", so a
# "….conf.bak" sitting next to it is inert.
SSHD_DROPIN = "/etc/ssh/sshd_config.d/99-panel-sshport.conf"
SSHD_DROPIN_BAK = SSHD_DROPIN + ".bak"
# Ubuntu 22.10+ ships sshd SOCKET-ACTIVATED: ssh.socket owns the listening socket and sshd inherits
# it, so `Port`/`ListenAddress` in sshd_config are parsed, validated by `sshd -t`, and then IGNORED.
# On such a host the drop-in above changes nothing and the port move always failed (safely -- the
# panel checked, saw the port was not listening, and reverted). The port has to be set on the SOCKET
# instead. Confirmed on Ubuntu 24.04.5: ssh.socket enabled+active with ListenStream=0.0.0.0:22, and
# `sshd -T` still reporting `port 22` with a Port drop-in in place.
SSHD_SOCKET_DROPIN = "/etc/systemd/system/ssh.socket.d/99-panel-sshport.conf"
SSHD_SOCKET_DROPIN_BAK = SSHD_SOCKET_DROPIN + ".bak"
# fail2ban's operator-owned jail file — see tools/panel-helper.
F2B_JAIL_LOCAL = "/etc/fail2ban/jail.local"
# The fail2ban log family, current plus rotated — see tools/panel-helper.
F2B_LOG_GLOB = "/var/log/fail2ban.log*"
# The most f2b-log-lines prints before it gives up with rc 3 — the helper's own ceiling, which this
# mirrors (tests/unit ties the two). A remote has no helper, so its shell form stops there itself.
F2B_LOG_MAX_BYTES = 8 * 1024 * 1024 - 65536

# Where `tailscale up` streams while it waits for authorisation — see tools/panel-helper. In /run
# (tmpfs, root-owned) rather than /tmp, where any local user could pre-create the file.
TS_UP_LOG = "/run/panel-tailscale-up.log"
TS_UP_POLL_SECONDS = 20
# The login URL `tailscale up` prints, pinned to the same charset the helper's own grep looks for.
# It lives here because BOTH callers need it and must agree: the remote flow (ssh_manager) and the
# panel-host flow (tailscale_integration) each read this line back off a host and render it into the
# panel's HTML. Whoever checks it must FULLMATCH — a prefix test accepts anything after the trusted
# part, and the far side's grep is running on a host whose output is exactly what is in question.
TS_LOGIN_URL_RE = re.compile(r"https://login\.tailscale\.com/[A-Za-z0-9/]+")
# A self-hosted control server (Headscale and the like), as `tailscale up --login-server=` takes it:
# http(s), a lower-case DNS name or IPv4 address, an optional port, and nothing after it (no path,
# query, userinfo or fragment). The panel stores it in this one spelling (control_url in
# tailscale_integration), and tools/panel-helper checks the same pattern (a unit test ties the two).
# "-" means Tailscale's own coordination server: no --login-server at all.
CONTROL_URL_RE = (r"https?://(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*"
                  r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?::[1-9][0-9]{0,4})?")
CONTROL_URL_MAX = 255


def ts_login_url_re(control="-"):
    """The login link `tailscale up` prints, for the control server it was pointed at.

    Tailscale's own: TS_LOGIN_URL_RE. A self-hosted one prints a link on ITSELF (Headscale:
    `<server_url>/register/<auth id>`, the id being URL-safe base64), so the pattern is that
    server's own address and a path in the same narrow charset, with "-" and "_" added. A default
    port may be spelled or left out by the server's own config, so `:443` (https) or `:80` (http)
    is optional when the stored address has none.
    """
    if control in (None, "", "-"):
        return TS_LOGIN_URL_RE
    m = re.fullmatch(r"(https?)://([^:/]+)(?::(\d+))?", control)
    if m is None:
        return TS_LOGIN_URL_RE
    port = (r"(?::%s)?" % (443 if m.group(1) == "https" else 80)) if m.group(3) is None \
        else ":" + m.group(3)
    return re.compile(r"%s://%s%s/[A-Za-z0-9/_-]+" % (m.group(1), re.escape(m.group(2)), port))


def _r40_control(args, i):
    """The control-server argument at `args[i]` (validated by the table), or "-" when none was given."""
    return args[i] if len(args) > i else "-"


def _r40_login_ere(control):
    """ts_login_url_re(control) as the POSIX ERE a remote's `grep -oE` takes (no helper there).

    Built from the same validated pieces, so the two cannot disagree; the panel re-checks what comes
    back with ts_login_url_re(...).fullmatch, because the remote's grep is not something it controls.
    """
    if control in (None, "", "-"):
        return r"https://login\.tailscale\.com/[A-Za-z0-9/]+"
    m = re.fullmatch(r"(https?)://([^:/]+)(?::(\d+))?", control)
    if m is None:
        return r"https://login\.tailscale\.com/[A-Za-z0-9/]+"
    port = ("(:%s)?" % (443 if m.group(1) == "https" else 80)) if m.group(3) is None else ":" + m.group(3)
    return r"%s://%s%s/[A-Za-z0-9/_-]+" % (m.group(1), m.group(2).replace(".", r"\."), port)


# `tailscale-ssh on|off` as the value `tailscale set --ssh=` takes (tools/panel-helper's twin).
R24T_SSH_PREF = {"on": "true", "off": "false"}

# The detached OS-update job — see tools/panel-helper. OS_UPDATE_LOG is the same file
# the os-update-log verb tails.
OS_UPDATE_DONE = "PANEL_OS_UPDATE_DONE:"
# What the OS-update job writes when `apt-get update` failed (the helper has the same text): the upgrade
# still runs on the lists apt has, and the job ends with apt-get update's exit code, never "installed".
R1231_STALE_LISTS = "The package lists could not be refreshed (see above), so newer updates may exist."
OS_UPDATE_STARTED = "__STARTED__"


# sshd_config directives the panel may set, and the values it may set them to — see
# tools/panel-helper. Both halves are closed sets; this is a hardening step, not an editor.
SSHD_DIRECTIVES = {
    "ClientAliveInterval": ("300",),
    "ClientAliveCountMax": ("2",),
    "PermitRootLogin": ("prohibit-password", "no"),
    "PasswordAuthentication": ("no", "yes"),
}
SSHD_CONFIG = "/etc/ssh/sshd_config"
# The panel's own hardening drop-in, and its header — both mirror tools/panel-helper exactly (a unit
# gate compares them), because the helper writes this file on the panel host and the remote
# rendering of sshd-set-directive writes the same file on every other host.
SSHD_HARDENING_DROPIN = "/etc/ssh/sshd_config.d/00-panel-hardening.conf"
SSHD_HARDENING_HEADER = (
    "# Managed by linuxgsm-panel. Sorts before the distro's drop-ins on purpose:\n"
    "# sshd uses the FIRST value it obtains for a keyword.\n")
SWAPFILE = "/swapfile"
SWAP_FSTAB_LINE = "/swapfile none swap sw 0 0"
FSTAB = "/etc/fstab"
# gamedig, the player-query tool: installed from the hash-locked lockfile committed in
# tools/gamedig, by tools/gamedig/install-gamedig.sh (see its header). The SAME directory on every
# host, because the weekly cron that re-runs the script names it and that cron is one body
# everywhere (a unit gate holds it, install.sh's GAMEDIG_DIR and this equal). A remote gets the three
# files from the gamedig-install verb; the panel host gets them from install.sh, root-owned and
# staged from root's own source, never from this checkout.
GAMEDIG_DIR = "/usr/local/lib/linuxgsm-panel/gamedig"
GAMEDIG_FILES = (("package.json", 0o644), ("package-lock.json", 0o644),
                 ("install-gamedig.sh", 0o755))
GAMEDIG_SRC = os.path.join(str(REPO_ROOT), "tools", "gamedig")

# NodeSource's apt repository, for a REMOTE host that needs Node.js — see nodesource-setup. The
# same values as install.sh's NODESOURCE_* for the panel host, and a unit gate holds the two
# together: one pinned key, one major, one set of paths, whichever way a host got its Node.
# The fingerprint is NodeSource's PUBLISHED repository key (not a secret); it is named without
# "KEY" because secret scanners read `..._KEY = "<40 hex>"` as a credential.
NODESOURCE_FINGERPRINT = "6F71F525282841EEDAF851B42F59B5F99B1BE0B4"
NODESOURCE_NODE_MAJOR = "24"
NODESOURCE_KEY_URL = "https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key"
# The remote fetch of it says --proto "=https": curl -L follows redirects, and without that one
# could move the fetch to plain http. Quoted, because the command can reach a login shell that
# is zsh, where a word starting with = is a command lookup.
NODESOURCE_KEYRING = "/usr/share/keyrings/nodesource.gpg"
NODESOURCE_SOURCES = "/etc/apt/sources.list.d/nodesource.sources"
NODESOURCE_PREFS = "/etc/apt/preferences.d/nodejs"


# The GMod shared-content box — see tools/panel-helper. Every path is BUILT from a validated user
# name and identifier; three of the verbs below end in `rm -rf` as root.
CONTENT_SUBDIR = "serverfiles"
CONTENT_CRON_PREFIX = "/etc/cron.d/lgsm-gmod-content"
GMOD_CFG_SUBPATH = "serverfiles/garrysmod/cfg"


# Ubuntu Pro services the panel offers. `pro` will happily take any service name; this is the set
# the UI actually exposes, so it is the set the helper accepts.
PRO_SERVICES = ("esm-infra", "esm-apps", "livepatch", "fips", "fips-updates", "fips-preview",
                "cis", "usg", "realtime-kernel", "landscape", "anbox-cloud", "ros", "ros-updates")


# Root-owned files the panel writes, by NAME. The content arrives on stdin and the path is looked
# up here — so a caller names a destination, it never supplies one. This is the whole reason the
# write verb is safe: there is no argument that could become a path.
#
# The sshd drop-in is deliberately NOT here. Getting an sshd config write wrong locks the operator
# out of their own host, so it keeps its current path until it gets a change of its own.
WRITE_TARGETS = {
    "apt-auto-upgrades": ("/etc/apt/apt.conf.d/20auto-upgrades", 0o644),
    "fail2ban-jail-local": ("/etc/fail2ban/jail.local", 0o644),
    "fail2ban-panel-whitelist": ("/etc/fail2ban/jail.d/zz-panel-whitelist.local", 0o644),
    "fail2ban-panel-filter": ("/etc/fail2ban/filter.d/linuxgsm-panel.conf", 0o644),
    "fail2ban-panel-jail": ("/etc/fail2ban/jail.d/linuxgsm-panel.conf", 0o644),
    # The ports fail2ban's sshd jail bans on, after an SSH port move. jail.d/*.local is read after
    # jail.local, so this applies on a stock install too, which has no jail.local to edit.
    "fail2ban-panel-sshd": ("/etc/fail2ban/jail.d/zz-panel-sshd.local", 0o644),
    "node-tools-cron": ("/etc/cron.d/lgsm-node-tools", 0o644),
    "sysctl-tailscale": ("/etc/sysctl.d/99-tailscale.conf", 0o644),
    # Added deliberately alongside the sshd verbs — see tools/panel-helper.
    "sshd-port-dropin": (SSHD_DROPIN, 0o644),
    # The socket-activated equivalent. Its content rule admits [Socket] and ListenStream lines and
    # NOTHING else: a systemd unit file accepts ExecStartPre=, so an unconstrained write here would
    # be arbitrary root execution, which the Port drop-in's grammar never had to consider.
    "sshd-socket-dropin": (SSHD_SOCKET_DROPIN, 0o644),
}





class VerbError(ValueError):
    """An argument did not pass validation.

    Never contains the rejected value: this text can reach the panel UI, and echoing
    attacker-controlled input back into a page is a reflection.
    """


# ── Validators ────────────────────────────────────────────────────────────────────────────────
# Deliberately strict. A rejected argument is a bug to fix at the call site, not a reason to fall
# back to something looser.

def _portspec(s):
    m = re.fullmatch(r"(\d{1,5})(?::(\d{1,5}))?(?:/(tcp|udp))?", str(s))
    if not m:
        raise VerbError("not a port specification")
    for p in (m.group(1), m.group(2)):
        if p is not None and not (1 <= int(p) <= 65535):
            raise VerbError("port out of range")
    if m.group(2) is not None and int(m.group(2)) < int(m.group(1)):
        raise VerbError("reversed port range")
    return str(s)


def _iface(s):
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", str(s)):
        raise VerbError("not an interface name")
    return str(s)


def _portspec_bare(s):
    """A port or range with NO /proto suffix.

    ufw has two syntaxes and they do not mix: `allow 27015/udp` (simple) and
    `allow from X to any port 27015 proto udp` (extended). Handing the extended form a
    "27015/udp" would emit `port 27015/udp proto udp`, which ufw rejects — so the verb that
    builds it only accepts a bare port, and a caller cannot express the broken command.
    """
    spec = _portspec(s)
    if "/" in spec:
        raise VerbError("port must not carry a protocol here; pass it as the proto argument")
    return spec


def canonical_cidr(s):
    """An address, or an address/prefix, as ipaddress SPELLS it; VerbError for anything else.

    What reaches the tool is the parsed value's text, never the input — see tools/panel-helper
    v_cidr, which this mirrors. An IPv6 zone id is refused first: ipaddress accepts one and keeps
    it verbatim, so 'fe80::1%x' plus spaces, `$(...)` or a newline passed, and was handed to
    fail2ban-client and ufw as root unchanged. A prefix keeps its host bits (2001:db8::1/64 stays
    that): ufw keeps an IPv6 source's host bits in the rule it stores, so masking them here would
    stop a delete matching the rule it names.
    """
    s = str(s)
    if "%" not in s:
        try:
            return str(ipaddress.ip_interface(s)) if "/" in s else str(ipaddress.ip_address(s))
        except ValueError:
            pass
    raise VerbError("not an IP address or network")


_cidr = canonical_cidr      # the name the verb tables below use


def _r23a_deny_source(s):
    """What `ufw-deny-ip` may deny: a canonical_cidr that is not EVERY address.

    canonical_cidr takes 0.0.0.0, ::, and any /0 network, and `ufw prepend deny from 0.0.0.0/0`
    puts a deny-everything rule at the top of the list: every incoming connection, SSH and the
    panel's own port included, is dropped from then on. No attacker's address is the unspecified
    one or every one, so neither is ever a block. The helper's v_r23a_deny_source mirrors this.
    """
    s = _cidr(s)
    if _r23a_denies_everything(s):
        raise VerbError("refusing to deny every address")
    return s


def _r23a_denies_everything(s):
    """Whether address or network `s` (canonical text) stands for no address or every address.

    0.0.0.0, ::, any /0, or a network starting at the unspecified address. False for anything that
    does not parse; the validators refuse that for their own reason.
    """
    try:
        net = ipaddress.ip_network(s, strict=False)
    except (TypeError, ValueError):
        return False
    return net.prefixlen == 0 or net.network_address.is_unspecified


def _comment(s):
    s = "" if s is None else str(s)
    if not re.fullmatch(r"[A-Za-z0-9 _.-]{0,60}", s):
        raise VerbError("comment outside [A-Za-z0-9 _.-] or over 60 characters")
    return s


def _fwa_port_range(s):
    """One port, or a lo:hi range with lo < hi, with NO /proto suffix: what a port block names.

    Stricter than _portspec: "27015:27015" is no range, and the protocol is its own argument (as
    _portspec_bare has it). Mirrors the helper's v_fwa_port_range.
    """
    m = re.fullmatch(r"([0-9]{1,5})(?::([0-9]{1,5}))?", str(s))
    if not m:
        raise VerbError("not a port or a port range")
    lo, hi = int(m.group(1)), int(m.group(2) or m.group(1))
    if not (1 <= lo <= 65535 and 1 <= hi <= 65535):
        raise VerbError("port out of range")
    if m.group(2) is not None and hi <= lo:
        raise VerbError("a range must run from a lower port to a higher one")
    return str(s)


# The source a family-only rule names (the helper's FWA_FAMILY_FROM): ufw lists either as
# "Anywhere", the IPv6 one with (v6), and keeps the rule to that family; `both` names none.
_FWA_FAMILY_FROM = {
    "v4": ["from", "0.0.0.0/0"],   # NOSONAR(S1313) - the IPv4 "any source" network, not a host
    "v6": ["from", "::/0"],
    "both": [],
}


def _yesno(s):
    if str(s) not in ("yes", "no"):
        raise VerbError("expected yes or no")
    return str(s)


def _routes(s):
    """A comma-separated CIDR list, or "-" — see tools/panel-helper. Each route canonical_cidr's."""
    if str(s) == "-":
        return "-"
    parts = str(s).split(",")
    if not (1 <= len(parts) <= 16):
        raise VerbError("expected 1..16 routes")
    routes = []
    for part in parts:
        try:
            routes.append(canonical_cidr(part))
        except VerbError:
            raise VerbError("not a route list")
    return ",".join(routes)


def _tags(s):
    if str(s) == "-":
        return "-"
    parts = str(s).split(",")
    if not (1 <= len(parts) <= 16):
        raise VerbError("expected 1..16 tags")
    for part in parts:
        if not re.fullmatch(r"tag:[a-z0-9][a-z0-9-]{0,30}", part):
            raise VerbError("not a tag list")
    return str(s)


def _authkey(s):
    """A tailnet auth key. Charset only — its value is a secret and is never echoed back."""
    if not re.fullmatch(r"[A-Za-z0-9_-]{10,200}", str(s)):
        raise VerbError("not an auth key")
    return str(s)


def _control_url(s):
    """A control server for `tailscale up --login-server`, or "-" for Tailscale's own (CONTROL_URL_RE)."""
    s = str(s)
    if s != "-" and (len(s) > CONTROL_URL_MAX or not re.fullmatch(CONTROL_URL_RE, s)
                     or int(s.rsplit(":", 1)[1] if s.count(":") == 2 else "1") > 65535):
        raise VerbError("not a control server address")
    return s


def ts_serve_argv(verb, grammar, mount, scheme, port):
    """`tailscale serve|funnel` argv for both CLI grammars — see tools/panel-helper.

    The upstream is BUILT HERE from a validated scheme and port, never accepted as a URL. That is
    the point: the caller cannot aim Tailscale Serve at anything but loopback on this machine.

    EVERY ARGUMENT IS VALIDATED HERE, not only by the verb table that wraps this.
    tool_argv() runs the same validators before calling this — but that covers only callers who go
    through a verb. tailscale_integration._ts_serve_args() calls this function DIRECTLY to build
    the UNPRIVILEGED command, and that path is tried FIRST, so the verb-table validation was
    guarding the root fallback alone. `mount` arrives from the JSON body of
    POST /api/tailscale/serve and reached the argv unchecked: in the legacy grammar it is a BARE
    POSITIONAL, so a value beginning with "-" is parsed by the tailscale CLI as an option rather
    than as a path. CodeQL alert py/command-line-injection #375 named that flow, source to sink,
    and it was right — the older dismissal of the same alert described the argv form (no shell,
    so no shell interpolation) which was true and beside the point.
    Re-validating is idempotent: each validator returns its input unchanged when it passes.
    """
    verb = _choice("serve", "funnel")(verb)
    grammar = _choice("modern", "legacy")(grammar)
    mount = _ts_mount(mount)
    scheme = _choice("http", "https+insecure")(scheme)
    port = _port(port)
    upstream = "%s://127.0.0.1:%s" % (scheme, port)
    if grammar == "modern":
        argv = ["tailscale", verb, "--bg", "--https=443"]
        if mount != "/":
            argv.append("--set-path=%s" % mount)
        argv.append(upstream)
        return argv
    return ["tailscale", verb, "--bg", "--https", "443", mount, upstream]


def ts_up_argv(ssh, routes, tags=None, auth_key=None, control="-"):
    """The `tailscale up` argument vector — see tools/panel-helper."""
    argv = ["tailscale", "up", "--accept-routes"]
    if control not in (None, "-"):
        argv.append("--login-server=%s" % control)
    if auth_key is not None:
        argv += ["--auth-key", auth_key]
    if ssh == "yes":
        argv.append("--ssh")
    if routes != "-":
        argv.append("--advertise-routes=%s" % routes)
    if tags not in (None, "-"):
        argv.append("--advertise-tags=%s" % tags)
    return argv


def _sshd_key(s):
    if str(s) not in SSHD_DIRECTIVES:
        raise VerbError("not a directive the panel hardens")
    return str(s)


def _directive_value(s):
    """A directive value's shape; the key's own allowed set is checked in check_args()."""
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", str(s)):
        raise VerbError("not a directive value")
    return str(s)


def _logdate(s):
    """A cutoff date for the fail2ban log read — see tools/panel-helper."""
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}(?:[ T]\d{2}:\d{2}(?::\d{2})?)?", str(s)):
        raise VerbError("not a log cutoff date")
    return str(s)


def _backup_name(s):
    """A LinuxGSM backup archive file name.

    No slashes, no traversal: this becomes one path segment under the game user's own backup
    directory and nothing else.
    """
    s = str(s)
    if "/" in s or ".." in s or not re.fullmatch(r"[A-Za-z0-9._-]{1,200}\.tar\.[A-Za-z0-9.]{1,20}", s):
        raise VerbError("not a backup file name")
    return s


# The longest relative path the panel may ask the helper to read. Deep game-server trees (addons,
# workshop content, map packs) are genuinely nested, so this is generous; it exists to bound the
# argument, not to second-guess a real layout.
MAX_RELPATH = 1024


def _relpath(s):
    """A path RELATIVE to a game user's home directory, for a download.

    Deliberately permissive about CHARACTERS. These files are named by mod authors, map packers and
    Windows tooling — spaces, brackets, apostrophes and non-ASCII are all ordinary — and a charset
    whitelist here would refuse real files that the browser is happily listing. That is affordable
    because the value never reaches a shell: it crosses as its own argv element, the helper joins it
    onto the home directory IT looks up from the passwd entry, and the containment check is redone
    with realpath after dropping to the game user. So what is checked here is SHAPE.

    Empty and "." are both refused, which is what keeps the home directory itself from being a
    download target — an accidental "archive everything" over a 13 GB game install is not a
    request worth honouring.
    """
    s = str(s)
    if not s or len(s) > MAX_RELPATH:
        raise VerbError("not a relative path")
    # NUL and newline would end the path early for anything that later reads it line-wise; an
    # absolute path would ignore the home directory entirely.
    if "\x00" in s or "\n" in s or s.startswith("/"):
        raise VerbError("not a relative path")
    if s == "." or any(part == ".." for part in s.split("/")):
        raise VerbError("path may not climb out of the home directory")
    return s


def _git_ref(s):
    """A git commit SHA, or "-" for none.

    Hex only: this value is exported into the environment of a root-run installer, so anything that
    could carry a flag, a path or a shell fragment is out.
    """
    s = str(s)
    if s == "-":
        return s
    if not re.fullmatch(r"[0-9a-f]{7,40}", s):
        raise VerbError("not a commit sha")
    return s


def _branch_name(s):
    """A git branch name, or "-" for none.

    No leading dash (it would read as a flag), no "..", and a conservative character set.
    """
    s = str(s)
    if s == "-":
        return s
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,99}", s) or ".." in s:
        raise VerbError("not a branch name")
    return s


def _restart_delay(s):
    """Seconds to wait before restarting the panel's own service.

    Bounded: the delay exists only so the triggering HTTP response can flush to the browser before
    the server goes down, so anything past a couple of minutes is a caller bug rather than a longer
    wait.
    """
    if not re.fullmatch(r"[1-9][0-9]{0,2}", str(s)) or int(s) > 300:
        raise VerbError("not a restart delay in 1..300")
    return str(s)


def _r25j_panel_port(s):
    """A port the panel itself may listen on: 1024..65535 (the helper's v_r25j_panel_port)."""
    if int(_port(s)) < 1024:
        raise VerbError("not a port the panel listens on")
    return str(s)


# A Let's Encrypt certificate's name, certbot's directory under /etc/letsencrypt/live (the helper's
# TLS_LE_NAME_RE): domain labels and dots only, never "..", a "/" or a leading "-".
TLS_LE_NAME_RE = (r"(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
                  r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*")


def _tls_le_name(s):
    """A Let's Encrypt certificate name (TLS_LE_NAME_RE)."""
    if not re.fullmatch(TLS_LE_NAME_RE, str(s)):
        raise VerbError("not a certificate name")
    return str(s)


def _port(s):
    """A single TCP port number, 1..65535.

    Distinct from _portspec, which also accepts ranges and a /proto suffix — this one is for "the
    port the panel listens on", where a range is meaningless.
    """
    if not re.fullmatch(r"[1-9][0-9]{0,4}", str(s)) or not (1 <= int(s) <= 65535):
        raise VerbError("not a port")
    return str(s)


# The only characters a mount point may contain. A LITERAL, and the returned mount is rebuilt out
# of it rather than handed back as the caller's own string — see _ts_mount.
_MOUNT_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-/"


def _ts_mount(s):
    """A Tailscale Serve mount point: "/" or "/name" with a couple of safe segments.

    Not a general path — no traversal, no scheme, no host, nothing that could turn the proxy target
    into something other than a path on this node.

    The value is REBUILT from _MOUNT_ALPHABET instead of being returned as-is, and that is not
    ceremony. Two reasons, in order of how much they matter:

      1. It enforces the character set independently of the regex. The regex is the thing that has
         to be right today; the rebuild is what holds if it is ever edited wrong. A character that
         is not in the alphabet cannot survive this function no matter what the pattern says.
      2. It is what a taint tracker can see. Validate-and-return-the-same-object reads as
         pass-through to CodeQL — this is alert #375, py/command-line-injection, which stayed open
         after the validation was added because the flow ran straight THROUGH this function
         (privileged.py:281 -> 408 -> 412 -> 417). The same engine declines to treat shlex.quote as
         a barrier, for the same reason. Every character of the result now comes from a module-level
         literal, so the returned string carries no data from the request.

    Behaviour is unchanged: the accepted set is exactly what the regex accepted before.
    """
    s = str(s)
    if s == "/":
        return "/"
    if not re.fullmatch(r"(?:/[A-Za-z0-9][A-Za-z0-9._-]{0,31}){1,3}", s):
        raise VerbError("not a mount point")
    out = []
    for ch in s:
        i = _MOUNT_ALPHABET.find(ch)
        if i < 0:                      # unreachable via the regex above; the belt to its braces
            raise VerbError("not a mount point")
        out.append(_MOUNT_ALPHABET[i])
    return "".join(out)


def _r24t_off_mount(s):
    """The mount a `tailscale serve ... off` names: _ts_mount's, or one of those plus one "/".

    Tailscale keeps "/x/" and "/x" as two handlers, so `off` has to name the one stored. The slash
    comes off for _ts_mount and goes back on as a literal, so every other character is rebuilt from
    its alphabet. Never "//" and never empty (an `off` with no mount clears the whole listener).
    """
    m = str(s)
    if len(m) > 1 and m.endswith("/"):
        inner = _ts_mount(m[:-1])
        if inner == "/":
            raise VerbError("not a mount point")
        return inner + "/"
    return _ts_mount(m)


def _jail(s):
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", str(s)):
        raise VerbError("not a jail name")
    return str(s)


def _username(s):
    """A Linux user name the panel is allowed to manage — see tools/panel-helper."""
    if not re.fullmatch(USERNAME_RE, str(s)):
        raise VerbError("not a user name")
    return str(s)


# Groups a content user's primary group is never called, and that would hand out privilege if it
# were. See _content_grant_remote. The same set as the helper's NEVER_ENROL_GROUPS, whose comment
# says why each of the second row (incus onwards) is there: they were missed until a survey of
# what Debian/Ubuntu packages create, and a group missing here is one a remote grant hands out.
_NEVER_A_CONTENT_GROUP = frozenset({"root", "wheel", "sudo", "admin", "adm", "shadow", "docker",
                                    "lxd", "disk", "staff",
                                    "incus-admin", "libvirt",
                                    "incus", "microk8s", "snap_microk8s", "lpadmin", "kmem",
                                    "src", "systemd-journal", "syslog", "ssl-cert"})


def _managed_user(s):
    """A Linux user name the panel may ACT ON — shape, and never a uid-0 account.

    The mirror of the helper's v_managed_user. Both tables are meant to say the same thing, and
    twenty slots had drifted: the helper refused uid 0 and this copy still accepted "root", so the
    REMOTE rendering of `userdel -r`, `pkill -9 -u`, `crontab -u … -l`, `usermod -aG` and the three
    download verbs would build the root form and send it. Locally the helper catches it; a remote
    host has no helper, which is exactly where the mirror is the only check there is.

    Two tests, because neither alone is enough. The NAME, because a remote host's passwd file is
    not this one's and "root" is uid 0 everywhere. And the local LOOKUP, for a host that has given
    uid 0 a second name. As in the helper it is uid 0, not a uid floor: install.sh creates the
    panel's own account with `useradd --system`, so a legitimate argument here is often uid < 1000.
    """
    s = _username(s)
    if s == "root":
        raise VerbError("refusing a uid-0 account")
    try:
        if pwd.getpwnam(s).pw_uid == 0:
            raise VerbError("refusing a uid-0 account")
    except KeyError:
        pass          # not an account HERE; the name is still a valid shape for a remote host
    return s


def _destroyable_user(s):
    """A Linux user the panel may DESTROY — _managed_user, and never the panel's own account.

    The mirror of the helper's v_destroyable_user, and separate from _managed_user for the reason
    given there: _managed_user gates 20 verbs, only four of which destroy anything, and the panel
    legitimately passes its OWN account to several of the others — `tailscale-release-operator`
    is built to take it, and on a single-box install the game-file reads and `crontab-list` take it
    too.
    """
    s = _managed_user(s)
    if _is_panel_account(s):
        raise VerbError("refusing the panel's own account")
    return s


# The panel's own install tree: this file is panel/security/privileged.py, so three levels up is
# the checkout root. Derived rather than imported to keep this module dependency-free (it is
# mirrored by tools/panel-helper, which must not import panel code).
_PANEL_DIR = os.path.realpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))


def _is_panel_account(name):
    """True if `name` is the panel's own account, or one whose home CONTAINS the panel install.

    The panel's own account is the one the panel runs as. This is the mirror of the helper's
    _is_panel_account — see that docstring for the full account; the short version is that `useradd
    --system` gives the panel's own user a uid below 1000 but NOT 0, so the uid-0 test above let it
    through, and installing a game server named after it ran `userdel -r` and `rm -rf --
    /home/<panel user>` as root over the panel's own database, both encryption keys, its config and
    every one of its backups.

    This copy is not redundant with the helper's. The helper is the check that runs on THIS host;
    this one is the only check there is on two paths the helper never sees — a remote host, which
    has no helper installed, and a local host still on the pre-helper wide sudo grant.

    Uses the panel process's own uid rather than SUDO_UID: unlike the helper, this code IS the
    panel, so it can simply ask who it is.
    """
    if _pw_name(os.getuid()) == name:
        return True
    home = os.path.realpath(HOME_ROOT + "/" + name)
    if _PANEL_DIR == home or _PANEL_DIR.startswith(home + "/"):
        return True
    return _owner_of(_PANEL_DIR) == name


def _pw_name(uid):
    """The account name for a uid, or "" when the host has no such account.

    A named lookup rather than a try/except around each call site: an empty `except: pass` is
    py/empty-except, and more to the point a caller that swallowed the error in place read as if
    the comparison had happened and failed. "" is a name no account can have, so it compares
    false against every candidate.
    """
    try:
        return pwd.getpwuid(uid).pw_name
    except (KeyError, OSError, ValueError, OverflowError):
        return ""


def _owner_of(path):
    """The name of the account owning `path`, or "" if that cannot be determined."""
    try:
        return _pw_name(os.stat(path).st_uid)
    except OSError:
        return ""


def home_of(user):
    """The home directory for a validated user name — built, never accepted. See the helper."""
    path = HOME_ROOT + "/" + _username(user)
    if not path.startswith(HOME_ROOT + "/") or len(path) <= len(HOME_ROOT) + 1 or ".." in path:
        raise VerbError("refusing to build that home path")
    return path


def _ident(s):
    """A game key or LinuxGSM script name — see tools/panel-helper."""
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,31}", str(s)):
        raise VerbError("not an identifier")
    return str(s)


def _ident_or_dash(s):
    """An identifier, or "-" for "this game has no LinuxGSM script"."""
    return "-" if str(s) == "-" else _ident(s)


def content_path(user, *parts):
    """A path under a content user's home, assembled from validated pieces — never accepted."""
    base = home_of(user)
    for part in parts:
        base = base + "/" + _ident(part)
    if not base.startswith(HOME_ROOT + "/") or ".." in base:
        raise VerbError("refusing to build that path")
    return base


def _linecount(s):
    """A number of log lines, bounded so a caller cannot ask for the whole journal."""
    if not re.fullmatch(r"[1-9][0-9]{0,4}", str(s)) or int(s) > 20000:
        raise VerbError("not a line count in 1..20000")
    return str(s)


def _portlist(s):
    """A comma-separated port list for a fail2ban jail — see tools/panel-helper."""
    parts = str(s).split(",")
    if not (1 <= len(parts) <= 10):
        raise VerbError("expected 1..10 ports")
    for p in parts:
        if not re.fullmatch(r"[1-9][0-9]{0,4}", p) or not (1 <= int(p) <= 65535):
            raise VerbError("not a port list")
    return str(s)


def _nice(s):
    """A nice value. renice's range is -20..19; anything else is a typo or an attempt."""
    if not re.fullmatch(r"-?(?:[0-9]|1[0-9]|20)", s) or not (-20 <= int(s) <= 19):
        raise VerbError("not a nice value in -20..19")
    return s


def _timezone(s):
    """An IANA timezone name: Etc/UTC, America/Chicago, America/Argentina/Buenos_Aires."""
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_+-]{0,29}(?:/[A-Za-z0-9_+-]{1,30}){0,2}", s):
        raise VerbError("not a timezone name")
    return s


def _pro_token(s):
    """An Ubuntu Pro subscription token.

    Charset-checked only — its VALUE is a secret, so it is never echoed back in an error, and
    callers redact it from any output they log.
    """
    if not re.fullmatch(r"[A-Za-z0-9]{16,64}", s):
        raise VerbError("not a subscription token")
    return s


def _dfpath(s):
    """A filesystem path to ask df about.

    Absolute, no traversal, no metacharacters — and it is only ever used as df's argument, which
    reads nothing but the mount table.
    """
    if not re.fullmatch(r"/[A-Za-z0-9._/-]{0,120}", s) or ".." in s:
        raise VerbError("not a path df may be asked about")
    return s


def _package(s):
    """A Debian package name, optionally with an architecture qualifier (libc6:i386).

    It must END alphanumeric. `apt-get install` reads a trailing `-` as "remove this one" and a
    trailing `+` as "install it", so `openssh-server-` passed here and REMOVED openssh-server, as
    root, from an install verb. Same rule as the helper's v_package and hosts.APT_PKG_RE.
    """
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9+.-]{0,59}[a-z0-9])?(?::[a-z0-9]{1,10})?", str(s)):
        raise VerbError("not a package name")
    return str(s)


class Rest:
    """A validator that consumes every remaining argument — see tools/panel-helper."""

    def __init__(self, check, minimum=1, maximum=64):
        """Validate each remaining argument with `check`; allow `minimum`..`maximum` of them."""
        self.check, self.minimum, self.maximum = check, minimum, maximum


def _rulenum(s):
    if not re.fullmatch(r"[1-9]\d{0,3}", str(s)):
        raise VerbError("not a rule number")
    return str(s)


# One rule's text from `ufw status numbered`, whitespace collapsed to single spaces — the helper's
# UFW_RULE_TEXT_RE, character for character (a unit test compares them). See v_ufw_rule_text there.
UFW_RULE_TEXT_RE = r"[A-Za-z0-9(][A-Za-z0-9_.,:/()#-]*(?: [A-Za-z0-9_.,:/()#-]+)*"


def _ufw_rule_text(s):
    if not isinstance(s, str) or len(s) > 200 or not re.fullmatch(UFW_RULE_TEXT_RE, s):
        raise VerbError("not a ufw rule")
    return s


def _choice(*allowed):
    def check(s):
        if str(s) not in allowed:
            raise VerbError("expected one of: " + ", ".join(allowed))
        return str(s)
    return check


# ── The verb table ────────────────────────────────────────────────────────────────────────────
# verb -> (validators, build(args) -> argv of the real tool, stdin or None)
#
# This mirrors tools/panel-helper's VERBS. Keep them identical — a unit test compares every verb's
# argv for a set of sample arguments and fails if they disagree.

# The LinuxGSM actions the panel may run as a game user. Mirrors app.RUNNABLE_ACTIONS plus the two
# mods subcommands panel/ops/ssh_manager/files.py drives; the unit suite asserts the three lists
# agree, so an action added to the panel cannot silently become unrunnable.
# The group install.sh names in the Runas position of the panel's second sudoers line, so that
# `lgsmpanel ALL=(%lgsmpanel-games) NOPASSWD: ALL` means "may become a game account, and no other".
# A literal here and in tools/panel-helper; never caller-supplied — the name IS the boundary.
GAME_GROUP = "lgsmpanel-games"

LGSM_ACTIONS = ("start", "stop", "restart", "monitor", "update", "validate", "backup",
                "details", "check-update", "force-update", "update-lgsm", "mods-update",
                "postdetails", "test-alert", "fastdl", "mods-install", "mods-remove",
                "wipe", "full-wipe", "workshop-update")


def _answers(s):
    """Keystrokes fed to a LinuxGSM command's stdin, comma-separated, or "-" for none.

    LinuxGSM prompts and the panel has to answer unattended -- a mod id then a "Y", or the eight
    yes/no questions fastdl asks and loops forever on at EOF. This replaces a here-string the panel
    built by f-string; see tools/panel-helper's v_answers for the full account.
    """
    s = str(s)
    if s == "-":
        return s
    parts = s.split(",")
    if not (1 <= len(parts) <= 16):
        raise VerbError("expected 1..16 answers")
    for part in parts:
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", part):
            raise VerbError("not an answer list")
    return s


def _pid(s):
    """A process id, 2..4194304 — see tools/panel-helper's v_pid."""
    s = str(s)
    if not re.fullmatch(r"[1-9][0-9]{0,6}", s) or not 2 <= int(s) <= 4194304:
        raise VerbError("not a process id")
    return s


def _cron_job_id(s):
    """A scheduled task's recorder id (hex) — see tools/panel-helper's v_cron_job_id."""
    s = str(s)
    if not re.fullmatch(r"[0-9a-f]{6,64}", s):
        raise VerbError("not a job id")
    return s


def _cron_b64(s):
    """A scheduled task's command, base64 as the crontab line carries it — see v_cron_b64."""
    s = str(s)
    if len(s) > 16384 or not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", s):
        raise VerbError("not a base64 command")
    return s


# ── root's own crontab (root-crontab-read / root-crontab-write) ─────────────────────────────────
# The one place the panel reads and writes root's crontab, for the owner's root cron page
# (panel/routes/root_cron.py). The command in a job runs as root by design, so what is checked is
# the SHAPE of every line, never what a command does: each line is blank, a comment, a variable
# (NAME=value) or a job whose five schedule fields (or one @keyword) are cron's own grammar, with
# no control character, so no line can smuggle in a second one. tools/panel-helper holds the same
# rules (ROOT_CRON_* and root_crontab_problem); a unit test runs both over one corpus.
#
# On the panel's own host both verbs are refused unless the operator opened them at install
# (PANEL_ROOT_CRON=1, recorded root-owned in panel.conf as root_cron=yes): without that, a write
# verb would hand anyone controlling the panel's account root on this host, which the narrow
# grant exists to prevent. A remote host is root to the panel by design (sudo over SSH), so there
# the owner's switch in the panel is the gate.
ROOT_CRON_MAX_BYTES = 65536
ROOT_CRON_MAX_LINES = 1000
ROOT_CRON_LINE_MAX = 4096
ROOT_CRON_SPECIALS = ("@reboot", "@yearly", "@annually", "@monthly", "@weekly", "@daily", "@midnight",
                      "@hourly")
ROOT_CRON_MONTHS = ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec")
ROOT_CRON_DAYS = ("sun", "mon", "tue", "wed", "thu", "fri", "sat")
# (lowest, highest, names) of minute, hour, day of month, month, day of week (0 and 7 are Sunday).
ROOT_CRON_FIELDS = ((0, 59, ()), (0, 23, ()), (1, 31, ()), (1, 12, ROOT_CRON_MONTHS), (0, 7, ROOT_CRON_DAYS))
ROOT_CRON_TEXT_RE = r"[^\x00-\x08\x0a-\x1f\x7f]*"
# A variable line is NAME=value, spaces allowed before the "=": the name is checked alone, after
# splitting at the first "=", so no pattern has to find where the name ends.
ROOT_CRON_ENV_NAME_RE = r"[A-Za-z_][A-Za-z0-9_]*"
ROOT_CRON_ITEM_RE = r"(\*|([0-9]{1,2})(?:-([0-9]{1,2}))?)(?:/([0-9]{1,2}))?"
# The panel's conf file the helper reads it from, and the key.
ROOT_CRON_CONF_KEY = "root_cron"
ROOT_CRON_DIR = "/etc/cron.d"
ROOT_CRON_DIR_FILE_RE = r"[A-Za-z0-9_-]{1,64}"
ROOT_CRON_DIR_MAX_FILES = 100
ROOT_CRON_DIR_FILE_MAX = 65536


def root_cron_field_ok(text, index):
    """Whether `text` is cron's grammar for schedule field `index` (0 minute .. 4 day of week).

    `*`, a number, a range, each with an optional step (`*/5`, `1-10/2`), or a comma list of
    those; a month or day name only on its own (crontab(5): "ranges or lists of names are not
    allowed"). Every number within the field's range, a range's start at most its end.
    """
    low, high, names = ROOT_CRON_FIELDS[index]
    if names and text.lower() in names:
        return True
    return all(_root_cron_item_ok(re.fullmatch(ROOT_CRON_ITEM_RE, part), low, high) for part in text.split(","))


def _root_cron_item_ok(m, low, high):
    """One comma-separated item of a schedule field (its ROOT_CRON_ITEM_RE match, or None)."""
    if not m:
        return False
    step = int(m.group(4)) if m.group(4) is not None else None
    if m.group(2) is not None:
        a = int(m.group(2))
        b = int(m.group(3)) if m.group(3) is not None else a
        if not low <= a <= b <= high or (step is not None and m.group(3) is None):
            return False
    return step is None or 1 <= step <= high


def root_cron_line_kind(line):
    """'blank', 'comment', 'env' or 'job' for one crontab line; '' when it is none of them."""
    if len(line) > ROOT_CRON_LINE_MAX or not re.fullmatch(ROOT_CRON_TEXT_RE, line):
        return ""
    s = line.strip(" \t")
    if not s:
        return "blank"
    if s.startswith("#"):
        return "comment"
    name, eq, _value = s.partition("=")
    if eq and re.fullmatch(ROOT_CRON_ENV_NAME_RE, name.rstrip(" \t")):
        return "env"
    return "job" if _root_cron_job_ok(s) else ""


def _root_cron_job_ok(s):
    """Whether `s` (a stripped line) is a job: an @keyword or five schedule fields, then a command."""
    if s.startswith("@"):
        word, _sep, rest = s.replace("\t", " ").partition(" ")
        return word in ROOT_CRON_SPECIALS and bool(rest.strip(" \t"))
    fields = s.split(None, 5)
    return len(fields) == 6 and bool(fields[5].strip()) and all(root_cron_field_ok(fields[i], i) for i in range(5))


def root_crontab_problem(text):
    """Why `text` may not be installed as root's crontab, in fixed words; "" when it may.

    Bounded in size and lines, ending in a newline (cron ignores a last line without one), and
    every line one root_cron_line_kind knows. Only a line NUMBER is named, never its text.
    """
    if not isinstance(text, str):
        return "not text"
    if len(text.encode("utf-8", "surrogateescape")) > ROOT_CRON_MAX_BYTES:
        return "too long"
    if text and not text.endswith("\n"):
        return "the last line has no newline"
    lines = text.split("\n")[:-1] if text else []
    if len(lines) > ROOT_CRON_MAX_LINES:
        return "too many lines"
    for n, line in enumerate(lines, 1):
        if not root_cron_line_kind(line):
            return "line %d is not a job, a variable, a comment or blank" % n
    return ""


def _sha256_hex(s):
    """A SHA-256 digest in hex: what root-crontab-write expects root's crontab to hash to now."""
    s = str(s)
    if not re.fullmatch(r"[0-9a-f]{64}", s):
        raise VerbError("not a sha256 digest")
    return s


# The remote form of root-crontab-read: the helper's output format, from a shell. One line
# `root-crontab ok <base64>` (or `root-crontab none` when root has no crontab), then one line
# `crond <name> <base64>` per regular file in /etc/cron.d that cron reads (a name of letters,
# digits, `_` and `-`), at most ROOT_CRON_DIR_MAX_FILES of them and the first
# ROOT_CRON_DIR_FILE_MAX bytes of each. A link is skipped, as the helper skips it.
_ROOT_CRON_READ_REMOTE = (
    "b=$(crontab -u root -l 2>/dev/null | base64 -w0; exit \"${PIPESTATUS[0]}\"); "
    "if [ $? -eq 0 ]; then echo \"root-crontab ok $b\"; else echo 'root-crontab none'; fi; "
    "i=0; for f in %(dir)s/*; do n=${f##*/}; "
    "case \"$n\" in ''|*[!A-Za-z0-9_-]*) continue ;; esac; "
    "[ ${#n} -le 64 ] && [ -f \"$f\" ] && [ ! -L \"$f\" ] || continue; "
    "i=$((i+1)); [ \"$i\" -le %(max)d ] || break; "
    "echo \"crond $n $(head -c %(size)d -- \"$f\" | base64 -w0)\"; done"
    % {"dir": ROOT_CRON_DIR, "max": ROOT_CRON_DIR_MAX_FILES, "size": ROOT_CRON_DIR_FILE_MAX})


def remote_root_crontab_write_command(content, expected):
    """The shell that installs `content` as root's crontab on a REMOTE host, if it still hashes to `expected`.

    The remote half of root-crontab-write (write_root_crontab picks the transport). The content is
    checked here with root_crontab_problem first, as the helper checks it, and travels base64 so
    every byte stays inert through the shell. Root's crontab is read and hashed on the host just
    before the install; when it is not what the page was showing (someone changed it meanwhile)
    nothing is written and the command exits 3.
    """
    why = root_crontab_problem(content)
    if why:
        raise VerbError(why)
    expected = _sha256_hex(expected)
    b64 = base64.b64encode(content.encode("utf-8", "surrogateescape")).decode()
    # The hash check and the install under one exclusive flock on cron's spool folder, as the helper's
    # (two writes at once both passed the check, and the second dropped the first one's change).
    return ("{ exec 9</var/spool/cron && { ! command -v flock >/dev/null || flock 9; }; } 2>/dev/null; cur=$(crontab -u root -l 2>/dev/null "
            "| sha256sum | cut -d' ' -f1); "
            "if [ \"$cur\" != %s ]; then echo \"root's crontab changed since it was read\"; exit 3; fi; "
            "echo %s | base64 -d | crontab -u root - 2>&1"
            % (shlex.quote(expected), shlex.quote(b64)))


# apt-upgrade-running's pgrep pattern: is an OS update already running? Its three ways of being one:
#   * apt-get upgrading, OPTIONS ANYWHERE before the subcommand. It needed `upgrade` straight after
#     `apt-get `, which the old foreground verb wrote; the panel's own os-update-run job puts its
#     flags first (`apt-get -y -o … full-upgrade`), so a second Install updates started a second
#     job: the shell form truncated the first one's log, and the helper's systemd unit refused
#     ("Couldn't start the update.") for an update that was running. A `-s` option is the update
#     check's simulation, never an update, and is not read as one;
#   * the helper's job itself (`panel-helper --job os-update-run`, or its forked child), which is
#     running while apt-get is still on `update` or `autoremove`;
#   * the shell form's script (remotes without the helper), by the header it writes.
# Each alternative starts with a bracket, so a remote's waiting `sudo bash -c 'pgrep -f …'`, whose
# command line holds this text, never matches itself.
# The last two alternatives on their own: is the PANEL's OS update running? os-update-own-running
# asks it when apt-upgrade-running has matched, because an `apt-get upgrade` someone started over
# SSH matches the first alternative too, and the panel's log of its own last run then read as this
# one's outcome ("Updates installed." while apt was still working).
_R31B_OWN_UPDATE_RE = ("[p]anel-helper( [^ ]+)* os-update-run( |$)"
                       "|[O]S update started")
_R30A_UPGRADE_RE = ("[a]pt-get( (-[^s -][^ ]*|--[^ ]+|[^- ][^ ]*))* "
                    "(upgrade|dist-upgrade|full-upgrade)( |$)|" + _R31B_OWN_UPDATE_RE)

_ARGV = {
    "ufw-status": ([_choice("plain", "numbered", "verbose")],
                   lambda a: [UFW, "status"] if a[0] == "plain" else [UFW, "status", a[0]], None),
    # The stored rules an inactive ufw does not list in `status` (hosts._open_ssh_port_rule).
    "ufw-show-added": ([], lambda a: [UFW, "show", "added"], None),
    "ufw-enable": ([], lambda a: [UFW, "--force", "enable"], None),
    "ufw-default": ([_choice("allow", "deny", "reject"), _choice("incoming", "outgoing", "routed")],
                    lambda a: [UFW, "default", a[0], a[1]], None),
    # The Firewall settings card (firewall.remote_ufw_set_*). Mirrors the helper.
    "ufw-disable": ([], lambda a: [UFW, "disable"], None),
    "ufw-logging": ([_choice("off", "low", "medium", "high", "full")],
                    lambda a: [UFW, "logging", a[0]], None),
    # UFW's stored files, read while it is off (the helper's do_fwa_ufw_stored; a remote gets the
    # shell form, _fwa_ufw_stored_remote).
    "ufw-stored-rules": ([], lambda a: [], None),
    # Deny or reject a port or range at the TOP of the list, one protocol per rule.
    "ufw-block-port": ([_choice("deny", "reject"), _fwa_port_range, _choice("tcp", "udp"),
                        _choice("v4", "v6", "both"), _comment],
                       lambda a: [UFW, "prepend", a[0], "proto", a[2]] + _FWA_FAMILY_FROM[a[3]]
                       + ["to", "any", "port", a[1]] + (["comment", a[4]] if a[4] else []), None),
    "ufw-delete-block-port": ([_choice("deny", "reject"), _fwa_port_range, _choice("tcp", "udp"),
                               _choice("v4", "v6", "both")],
                              lambda a: [UFW, "delete", a[0], "proto", a[2]] + _FWA_FAMILY_FROM[a[3]]
                              + ["to", "any", "port", a[1]], None),
    "ufw-allow-port-family": ([_choice("v4", "v6"), _fwa_port_range, _choice("tcp", "udp", "any"), _comment],
                              lambda a: [UFW, "allow"] + (["proto", a[2]] if a[2] != "any" else [])
                              + _FWA_FAMILY_FROM[a[0]] + ["to", "any", "port", a[1]]
                              + (["comment", a[3]] if a[3] else []), None),
    "ufw-allow-port": ([_portspec, _comment],
                       lambda a: [UFW, "allow", a[0]] + (["comment", a[1]] if a[1] else []), None),
    "ufw-allow-proto-port": ([_choice("tcp", "udp"), _portspec, _comment],
                             lambda a: [UFW, "allow", "proto", a[0], "to", "any", "port", a[1]]
                             + (["comment", a[2]] if a[2] else []), None),
    "ufw-delete-allow-proto-port": ([_choice("tcp", "udp"), _portspec],
                                    lambda a: [UFW, "delete", "allow", "proto", a[0], "to", "any",
                                               "port", a[1]], None),
    # ── fail2ban ──
    "f2b-log-lines": ([_logdate], lambda a: [], None),
    "f2b-status": ([], lambda a: [F2B, "status"], None),
    "f2b-status-jail": ([_jail], lambda a: [F2B, "status", a[0]], None),
    "f2b-unban": ([_jail, _cidr], lambda a: [F2B, "set", a[0], "unbanip", a[1]], None),
    "f2b-reload": ([], lambda a: [F2B, "reload"], None),

    # ── systemd units, from a fixed list ──
    "service-restart": ([_choice(*UNITS)], lambda a: [SYSTEMCTL, "restart", a[0]], None),
    # The panel restarting ITSELF. A detached transient timer, because the panel's unit is
    # KillMode=control-group: a normal child would be killed along with the process performing the
    # restart. Everything here is fixed but the delay, which is bounded to 1..300.
    "panel-restart": ([_restart_delay],
                      lambda a: [SYSTEMD_RUN, "--on-active=%s" % a[0], "--collect",
                                 SYSTEMCTL, "restart", PANEL_UNIT], None),
    # Takes the Tailscale operator role back from the panel's own account, when it holds it (see
    # tools/panel-helper). This was `tailscale-set-operator`, which MADE the panel the operator: an
    # operator writes to tailscaled with no sudo, so it could join the host to another tailnet or
    # turn Tailscale SSH on, round the narrow grant. No verb can make anyone the operator now; every
    # Tailscale write on the panel's host is one of the verbs below. The helper performs it (it
    # reads the prefs first), so it has no tool form.
    "tailscale-release-operator": ([_managed_user], lambda a: [], None),
    # Tailscale SSH on or off: `tailscale set --ssh=…` changes that one pref and cannot change the
    # tailnet, so this is SSH on the tailnet the host has already joined.
    "tailscale-ssh": ([_choice("on", "off")],
                      lambda a: ["tailscale", "set", "--ssh=%s" % R24T_SSH_PREF[a[0]]], None),
    "service-reload": ([_choice(*UNITS)], lambda a: [SYSTEMCTL, "reload", a[0]], None),
    "service-enable-now": ([_choice(*UNITS)], lambda a: [SYSTEMCTL, "enable", "--now", a[0]], None),
    "service-disable-now": ([_choice(*UNITS)], lambda a: [SYSTEMCTL, "disable", "--now", a[0]], None),

    # sysctl -p on one of the panel's own drop-ins. The NAME maps to the same path the write verb
    # uses, so the two cannot point at different files.
    # `tailscale serve|funnel` — proxies the panel onto the tailnet. Five validated arguments and
    # nothing else: which subcommand, which CLI grammar (the flag spelling changed around 1.58, so
    # the caller tries both), the mount point, and the loopback scheme + port. The upstream URL is
    # assembled inside ts_serve_argv from the last two, so it is always 127.0.0.1 — a caller cannot
    # point Serve at another host.
    "tailscale-serve": ([_choice("serve", "funnel"), _choice("modern", "legacy"), _ts_mount,
                         _choice("http", "https+insecure"), _port],
                        lambda a: ts_serve_argv(a[0], a[1], a[2], a[3], a[4]), None),
    # The one port the helper's `tailscale-serve` publishes: the panel's own, recorded root-side in
    # panel.conf. Moved when the panel's port changes, to a port no other account listens on. The
    # helper performs it, so it has no tool form.
    "panel-port-record": ([_r25j_panel_port], lambda a: [], None),
    # Removing ONE Serve mapping, always named by listener AND mount: with no --set-path, `off`
    # removes every mount on the listener, the other apps' with the panel's.
    "tailscale-serve-off": ([_choice("https", "http"), _port, _r24t_off_mount],
                            lambda a: ["tailscale", "serve", "--%s=%s" % (a[0], a[1]),
                                       "--set-path=%s" % a[2], "off"], None),
    # `tailscale serve status`, for a Tailscale old enough to answer it only to root or the operator.
    "tailscale-serve-status": ([], lambda a: ["tailscale", "serve", "status"], None),
    "sysctl-reload": ([_choice("tailscale")],
                      lambda a: ["sysctl", "-p", WRITE_TARGETS["sysctl-" + a[0]][0]], None),

    # ── root-owned file writes ──
    # The content travels on stdin, so the argv is only the destination NAME. Locally the helper
    # does the write itself; remotely it is still `base64 -d > path`, because a remote host has no
    # helper — but the path comes from this table rather than from a call site either way.
    "write-file": ([_choice(*sorted(WRITE_TARGETS))], lambda a: [], None),

    # ── the GMod shared-content box ──
    "content-scan": ([Rest(_ident)], lambda a: [], None),
    "content-dir-create": ([_managed_user], lambda a: [], None),
    "content-game-present": ([_managed_user, _ident], lambda a: [], None),
    "content-script-present": ([_managed_user, _ident], lambda a: [], None),
    "content-game-remove": ([_managed_user, _ident, _ident_or_dash], lambda a: [], None),
    "content-cron-write": ([_managed_user], lambda a: [], None),
    "content-cron-remove": ([_managed_user], lambda a: [], None),
    "content-grant-read": ([_managed_user, _username, _managed_user, Rest(_ident)],
                           lambda a: [], None),
    "gmod-mount-read": ([_managed_user], lambda a: [], None),

    # ── Ubuntu Pro ──
    "pro-status": ([], lambda a: ["pro", "status", "--format", "json"], None),
    # The token is the one argument that never reaches an argv: see SECRET_STDIN.
    "pro-attach": ([_pro_token], lambda a: ["pro", "attach", "--attach-config", "-"], None),
    "pro-service": ([_choice("enable", "disable"), _choice(*PRO_SERVICES)],
                    lambda a: ["pro", a[0], a[1], "--assume-yes"], None),
    "pro-detach": ([], lambda a: ["pro", "detach", "--assume-yes"], None),

    # ── misc host controls ──
    # renice takes a LIST of users, so the game servers can all be re-niced in one call.
    "renice-users": ([_nice, Rest(_managed_user)],
                     lambda a: ["renice", "-n", a[0], "-u"] + a[1:], None),
    "set-timezone": ([_timezone], lambda a: ["timedatectl", "set-timezone", a[0]], None),
    # Both of these used to end in `| awk '…'` running as root. The verb returns the raw output and
    # the panel parses it, so no awk program is built from anything.
    "sshd-effective-config": ([], lambda a: ["sshd", "-T"], None),
    "disk-free": ([_dfpath], lambda a: ["df", "-PB1", a[0]], None),

    # ── tailscale ──
    # The auth key is read from stdin (`file:/dev/stdin`), never passed as a value: SECRET_STDIN.
    # The control server is an optional last argument (Rest, 0..1), so a caller that names none
    # joins Tailscale's own exactly as before.
    "tailscale-up-key": ([_authkey, _yesno, _routes, _tags, Rest(_control_url, 0, 1)],
                         lambda a: ts_up_argv(a[1], a[2], a[3], auth_key="file:/dev/stdin",
                                              control=_r40_control(a, 4)), None),
    "tailscale-up-login": ([_yesno, _routes, Rest(_control_url, 0, 1)], lambda a: [], None),

    # ── host hardening ──
    "sshd-set-directive": ([_sshd_key, _directive_value], lambda a: [], None),
    "create-swapfile": ([], lambda a: [], None),
    # The kept copies of databases, those past their DB_ARCHIVE_DAYS (the daily pass, on every host).
    "database-archive-prune": ([], lambda a: [], None),
    # gamedig from the committed lockfile: the three files of tools/gamedig written to GAMEDIG_DIR,
    # then install-gamedig.sh run there. Zero arguments: the content is this checkout's, read at
    # call time, never a caller's. REMOTE hosts only (the add-host bootstrap and the daily pass);
    # the helper refuses it, because on the panel host root must not install what the panel-owned
    # checkout holds — install.sh places those files there from root's own source. See
    # _gamedig_install_remote.
    "gamedig-install": ([], lambda a: [], None),
    # Configure NodeSource's apt repository with its signing key pinned by fingerprint. Zero
    # arguments: the URL, fingerprint, major and paths are the constants above. REMOTE hosts only
    # (the add-host bootstrap, which refuses the panel's own host); the helper refuses it, and the
    # panel host's NodeSource is install.sh's. See _nodesource_setup_remote.
    "nodesource-setup": ([], lambda a: [], None),

    # ── sshd port changes ──
    "sshd-backup-dropin": ([], lambda a: [], None),
    "sshd-restore-dropin": ([], lambda a: [], None),
    "sshd-socket-backup": ([], lambda a: [], None),
    "sshd-socket-restore": ([], lambda a: [], None),
    "sshd-socket-discard": ([], lambda a: [], None),
    # Is sshd socket-activated on this host? Decides WHICH drop-in the port move writes.
    "sshd-socket-active": ([], lambda a: [SYSTEMCTL, "is-active", "ssh.socket"], None),
    # A changed unit file is inert until systemd re-reads it.
    "systemd-daemon-reload": ([], lambda a: [SYSTEMCTL, "daemon-reload"], None),
    "sshd-discard-backup": ([], lambda a: [], None),
    "f2b-set-sshd-ports": ([_portlist], lambda a: [], None),
    "sshd-validate": ([], lambda a: ["sshd", "-t"], None),
    "listening-sockets": ([], lambda a: ["ss", "-lnt"], None),
    # ...with each socket's owner: `-e` adds uid (non-root only) and the systemd cgroup, so the port
    # move can tell sshd from an unprivileged account that took the port first. A verb of its own
    # rather than a change to the one above: an installed helper older than this refuses it
    # outright, which the caller reads as "owner unknown", instead of answering in the old format.
    "listening-sockets-owner": ([], lambda a: ["ss", "-lnte"], None),
    "reboot-delayed": ([], lambda a: [], None),

    # ── cron and user accounts ──
    "crontab-list": ([_managed_user], lambda a: ["crontab", "-u", a[0], "-l"], None),
    # An uninstalled server's crontab, removed before its account (userdel -r leaves it behind).
    # A destroy verb: the panel's own account is refused, as for userdel. See tools/panel-helper.
    "crontab-remove": ([_destroyable_user], lambda a: ["crontab", "-u", a[0], "-r"], None),
    "user-create": ([_managed_user], lambda a: ["useradd", "-m", "-s", "/bin/bash", a[0]], None),
    "user-lock-password": ([_managed_user], lambda a: ["passwd", "-l", a[0]], None),
    "user-delete": ([_destroyable_user], lambda a: ["userdel", "-r", a[0]], None),
    "user-delete-force": ([_destroyable_user], lambda a: ["userdel", "-r", "-f", a[0]], None),
    "user-kill-processes": ([_destroyable_user], lambda a: ["pkill", "-9", "-u", a[0]], None),
    # rm -rf as root: the path is CONSTRUCTED from a validated name, never passed in.
    "user-remove-home": ([_destroyable_user], lambda a: ["rm", "-rf", "--", home_of(a[0])], None),

    # ── log reads ──
    # Neither journalctl nor tail is ever handed a caller's target: the SOURCE is a name from a
    # fixed set and this table maps it to units or to a path, so no path crosses the boundary.
    "journal": ([_choice(*JOURNAL_SOURCES), _linecount],
                lambda a: journal_argv(a[0], a[1]), None),
    "journal-cron": ([], lambda a: ["journalctl", "SYSLOG_IDENTIFIER=CRON", "_UID=0", "--since", CRON_JOURNAL_SINCE,
                                    "-o", "short-unix", "--no-pager"], None),
    # ...and the newest run of each command ONE account's cron ran: a few lines rather than every
    # account's 14 days. The helper reads and filters it; a remote gets the same as journalctl|awk.
    "journal-cron-account": ([_managed_user, _choice(*CRON_JOURNAL_SPANS)], lambda a: [], None),
    "log-tail": ([_choice(*LOG_FILES), _linecount],
                 lambda a: ["tail", "-n", a[1], LOG_FILES[a[0]]], None),
    "os-update-log": ([], lambda a: ["tail", "-c", "20000", OS_UPDATE_LOG], None),

    # ── apt / dpkg ──
    # Error-Mode=any: apt-get update exits 0 when a mirror could not be reached, keeping its old lists.
    "apt-update": ([], lambda a: [APT, "update", "-qq", "-o", "APT::Update::Error-Mode=any"], None),
    "os-update-run": ([], lambda a: [], None),
    # Offline database repair. Zero arguments on purpose: the database path comes from the
    # root-owned panel.conf that install.sh wrote, never from the caller. See tools/panel-helper.
    "panel-db-repair": ([], lambda a: [], None),
    # Swap a staged backup into place. Zero arguments: both the staging directory and the
    # destinations come from the root-owned panel.conf, so a caller picks neither the source nor
    # the target of a root-run copy. See tools/panel-helper.
    "panel-restore": ([], lambda a: [], None),
    # Copy one Let's Encrypt certificate into data/ssl for the panel to check and load. The name is
    # the only argument; both paths are fixed in the helper (do_tls_le_copy).
    "tls-le-copy": ([_tls_le_name], lambda a: [], None),
    # Root's own crontab, for the owner's root cron page: read it (with /etc/cron.d, read-only),
    # and install a new one, given on stdin, only while the current one still hashes to the digest
    # passed. Both are refused on the panel's host unless opened at install. See ROOT_CRON_*.
    "root-crontab-read": ([], lambda a: [], None),
    "root-crontab-write": ([_sha256_hex], lambda a: [], None),
    # Panel self-update. Two validated arguments — a commit sha and a branch, each of which may be
    # "-" for none — exported into the environment of a ROOT-OWNED installer. See tools/panel-helper
    # for what this deliberately does not claim to make safe.
    "panel-self-update": ([_git_ref, _branch_name], lambda a: [], None),
    # Install Tailscale on this host. Zero arguments; the URL is fixed in the helper. See there
    # for what this does and does not claim about running a downloaded installer as root.
    "tailscale-install": ([], lambda a: [], None),
    # Stream a game server backup for download. The helper drops to the GAME user before opening
    # the file — reading it as root would turn a download button into "hand me any file on the
    # box". See tools/panel-helper.
    "game-backup-read": ([_managed_user, _backup_name], lambda a: [], None),
    # Download one file, or a .tar.gz of one directory, from under a game user's home — the read
    # side of the panel's file browser. Both drop to the GAME user before opening anything, for
    # the same reason game-backup-read does: reading as root would turn a download button into
    # "hand me any file on the box". See tools/panel-helper.
    "game-file-read": ([_managed_user, _relpath], lambda a: [], None),
    "game-dir-tar": ([_managed_user, _relpath], lambda a: [], None),
    # Find LinuxGSM instances already installed on this host. Zero arguments; the helper walks
    # /home itself. It needed root for one thing only — reading another user's crontab.
    "lgsm-discover": ([], lambda a: [], None),
    # Which game users have a pending cron restart. Local: the helper walks /home as root.
    # Remote: the shell form below, which is what this always was.
    "restart-flags": ([], lambda a: [], None),
    # One LinuxGSM action, run as the game user. Local-only by design: a remote host runs the same
    # thing over SSH as `sudo -u <user>`, which is the operator's sudoers to arrange, not ours --
    # see run_as_game_user, which picks the transport and keeps the remote form unchanged.
    "lgsm-command": ([_managed_user, _ident, _choice(*LGSM_ACTIONS), _answers,
                      _choice("yes", "no")], lambda a: [], None),
    # A scheduled task's "Run now", as its account, in a transient scope of its own so a task that
    # starts the server does not leave it in the panel's cgroup. Local-only, like lgsm-command:
    # run_cron_job_now picks the transport and keeps the remote shell form. See tools/panel-helper.
    "cron-run-now": ([_managed_user, _cron_job_id, _cron_b64], lambda a: [], None),
    # Game-server processes already in the panel's own cgroup, moved into scopes of their own, once
    # at panel start; and the panel's local web terminal shell, given one when it opens. Both act
    # only on the panel's own cgroup on the panel's own host. See tools/panel-helper.
    "adopt-game-processes": ([], lambda a: [], None),
    "terminal-scope": ([_pid], lambda a: [], None),
    # Put a game account in the group the local sudoers grant names. Local-only: on a remote host
    # the panel's rights are the operator's sudoers to arrange, and this group means nothing there.
    "gameuser-group": ([_managed_user], lambda a: [], None),
    # A game account's add-ons in rootless containers (panel/services/addons.py): a range of
    # subordinate uids and gids for the container's user namespace, and lingering so the account's
    # user manager runs (and starts its add-ons at boot) with nobody signed in. Release turns the
    # lingering off again, stops the account's user manager and clears its failed state; the ranges
    # stay, as useradd would have left them. Neither takes the panel's own account. See
    # tools/panel-helper (do_addon_account_prepare, do_addon_account_release).
    "addon-account-prepare": ([_destroyable_user], lambda a: [], None),
    "addon-account-release": ([_destroyable_user, _choice("keep", "forget")], lambda a: [], None),
    # Free Steam's per-user crash-dump slots. The helper owns the path list; this side only
    # validates the account name. See do_steam_dumps_sweep in tools/panel-helper.
    "steam-dumps-sweep": ([_managed_user], lambda a: [], None),
    # apt's default set, and nothing more: Ubuntu's phased rollouts are never forced (it took a
    # "phased" choice that told apt to always include phased updates, until that was changed to
    # "respect deferred updates"). A deferred update installs once its rollout reaches the host;
    # the OS Updates card lists it apart until then (system_ops.split_held).
    "apt-full-upgrade": ([], lambda a: [APT, "full-upgrade", "-y"] + APT_CONFOLD, None),
    "apt-upgrade": ([], lambda a: [APT, "upgrade", "-y"] + APT_CONFOLD, None),
    "apt-autoremove": ([], lambda a: [APT, "autoremove", "-y"], None),
    "apt-install": ([Rest(_package)], lambda a: [APT, "install", "-y"] + a, None),
    # A separate verb rather than a flag on apt-install: --no-install-recommends is right for a
    # game's dependency list (LinuxGSM names exactly what it needs, and recommends drag in
    # desktop-sized trees on a headless box) and wrong for the panel's own installs of fail2ban
    # and unattended-upgrades, which rely on theirs.
    "apt-install-minimal": ([Rest(_package)],
                            lambda a: [APT, "install", "-y", "--no-install-recommends"] + a, None),
    # steamcmd's Steam licence is a debconf prompt; unanswered, apt blocks forever on input nobody
    # can give. The preseed is a fixed string in the helper — see do_steamcmd_install.
    "steamcmd-install": ([], lambda a: [], None),
    "apt-add-repo": ([_choice(*REPOS)], lambda a: ["add-apt-repository", "-y", a[0]], None),
    "dpkg-add-arch": ([_choice("i386")], lambda a: ["dpkg", "--add-architecture", a[0]], None),
    # Fixed pgrep patterns: pgrep takes a regex, so it is written here and never comes from a caller.
    # `[a]pt-get`, not `apt-get`: on a remote this runs as `sudo bash -c 'pgrep -f …'`, and sudo
    # (with pam_session, Ubuntu's default) forks and WAITS, so its own process — whose command line
    # holds the pattern — was the match: "apt is running" on every remote, always. The bracket
    # matches the same processes and never its own text.
    "apt-any-running": ([], lambda a: ["pgrep", "-f", "[a]pt-get"], None),
    # "Is an OS update already running?", asked before os-update-run starts one: _R30A_UPGRADE_RE.
    "apt-upgrade-running": ([], lambda a: ["pgrep", "-f", _R30A_UPGRADE_RE], None),
    # ...and whether that is the panel's own job (_R31B_OWN_UPDATE_RE).
    "os-update-own-running": ([], lambda a: ["pgrep", "-f", _R31B_OWN_UPDATE_RE], None),
    "dpkg-lock-held": ([], lambda a: ["fuser", "/var/lib/dpkg/lock-frontend"], None),
    "reboot": ([], lambda a: ["reboot"], None),

    "ufw-delete-limit-port": ([_portspec], lambda a: [UFW, "delete", "limit", a[0]], None),
    # Only OpenSSH: the panel deletes exactly this one UFW application profile, so the validator is
    # the literal rather than an app-name pattern — the narrowest thing that still works.
    "ufw-delete-allow-app": ([_choice("OpenSSH")], lambda a: [UFW, "delete", "allow", a[0]], None),
    "ufw-limit-port": ([_portspec], lambda a: [UFW, "limit", a[0]], None),
    "ufw-allow-iface": ([_iface], lambda a: [UFW, "allow", "in", "on", a[0]], None),
    "ufw-delete-allow-port": ([_portspec], lambda a: [UFW, "delete", "allow", a[0]], None),
    # Allow a port only FROM a given address or network. Every other allow verb opens a port to
    # the whole internet; only DENY took an address. So "SSH from my home IP" or "RCON from the
    # LAN" could not be expressed at all — the choice was world-open or closed. Argument order is
    # ufw's own: from <cidr> to any port <spec> proto <tcp|udp>.
    "ufw-allow-from-port": ([_cidr, _portspec_bare, _choice("tcp", "udp"), _comment],
                            lambda a: [UFW, "allow", "from", a[0], "to", "any",
                                       "port", a[1], "proto", a[2]]
                            + (["comment", a[3]] if a[3] else []), None),
    "ufw-delete-allow-from-port": ([_cidr, _portspec_bare, _choice("tcp", "udp")],
                                   lambda a: [UFW, "delete", "allow", "from", a[0], "to", "any",
                                              "port", a[1], "proto", a[2]], None),
    # `prepend`, never `insert 1`: ufw numbers IPv4 rules first, so position 1 is always an IPv4
    # slot and it refuses an IPv6 rule there ("Invalid position '1'") whenever any IPv4 rule
    # exists — and `allow OpenSSH` alone makes one. Every IPv6 block failed on a firewalled host.
    # `prepend` puts the rule at the top of its own address family's list, for either family.
    "ufw-deny-ip": ([_r23a_deny_source, _comment],
                    lambda a: [UFW, "prepend", "deny", "from", a[0]]
                    + (["comment", a[1]] if a[1] else []), None),
    "ufw-delete-deny-ip": ([_cidr], lambda a: [UFW, "delete", "deny", "from", a[0]], None),
    "ufw-delete-num": ([_rulenum], lambda a: [UFW, "delete", a[0]], "y\n"),
    # Rule <n> is deleted only while it still reads <text>, checked and deleted in one root run —
    # the helper does it itself (do_ufw_delete_num_if); a remote gets the shell form below.
    "ufw-delete-num-if": ([_rulenum, _ufw_rule_text], lambda a: [], None),
}



def _content_grant_remote(a):
    """The remote form of content-grant-read: usermod, then the traversal and read bits.

    The GROUP is read off the host (`id -gn <content user>`) and handed back in, so a host that
    answers "root" turns this into `usermod -aG root <gmod user>` — gid 0 on every root:root 0640
    file there. The helper refuses that locally by comparing the named group against the content
    user's REAL primary group; a remote host has no helper and no passwd file this process can
    read, so the name is what there is to check. root and the standard escalation groups are the
    ones with no legitimate answer here: a content account's primary group is its own name.
    """
    content_user, group, gmod_user, games = a[0], a[1], a[2], a[3:]
    if group in _NEVER_A_CONTENT_GROUP:
        raise VerbError("refusing to grant membership of that group")
    # The chmods run AS THE CONTENT ACCOUNT, not as root. chmod follows a symlink named on its
    # command line, and `chmod -R` walks into one that is its operand: the content account owns
    # ~/serverfiles and everything under it, so `~/serverfiles/cstrike -> /etc` made root add
    # g+rX to /etc and every file beneath it — the exact hole the helper closed with
    # _chmod_nofollow, left open on every remote. As the owner, chmod can change only what the
    # account already owns, which is all a content grant ever needs to touch. usermod stays root's.
    as_cu = "runuser -u %s -- " % shlex.quote(content_user)
    # Traversal outermost-first: the home, then serverfiles. The shell form skipped serverfiles
    # because it was created group-readable; it is created private now.
    chmods = [as_cu + "chmod g+x %s" % shlex.quote(home_of(content_user)),
              as_cu + "chmod g+x %s" % shlex.quote(content_path(content_user, CONTENT_SUBDIR))]
    chmods += [as_cu + "chmod -R g+rX %s" % shlex.quote(content_path(content_user, CONTENT_SUBDIR, g))
               for g in games]
    # Every step still runs when one fails, and the verb's answer is usermod's — the helper's rule
    # (do_content_grant_read): the membership IS the grant, so `a; b; c` answering 0 after a
    # usermod that failed made the GMod mount say "Mounted" for a server that could read none of
    # the content. The chmods stay best-effort, as the helper's are: counting them too made one
    # missing game tree (a TF2 download that ran out of disk) fail the whole grant on a remote,
    # so the CS:S beside it was not mounted either, while the panel host mounted it.
    return ("_cgr=0; usermod -aG %s %s || _cgr=1; " % (shlex.quote(group), shlex.quote(gmod_user))
            + "; ".join("%s || :" % p for p in chmods) + '; [ "$_cgr" = 0 ]')


# Verbs the helper implements itself, with no tool to run. A REMOTE host has no helper, so each one
# needs the shell form it has always been sent — kept here, beside the verb, so the two renderings
# cannot drift. These are byte-identical to what the call sites used to build inline.
# Verbs the helper performs ITSELF (empty argv) that never reach run_privileged's REMOTE branch.
# Everything else with an empty argv needs a _REMOTE_ACTIONS entry, or remote_command renders it as
# " 2>&1": that runs, prints nothing, exits 0, and tells the caller the verb succeeded. A unit test
# holds this set and _REMOTE_ACTIONS between them against the verb table, so a new action verb
# cannot be added without saying which of the two it is.
#
# Two reasons a verb belongs here, and the comment says which:
#   * it is about the PANEL'S OWN machine, so a remote form is meaningless; or
#   * its caller branches on is_local_server() first and has its own remote builder, so the
#     helper_argv form is only ever the local half of an already-two-sided function.
LOCAL_ONLY_VERBS = frozenset({
    "gameuser-group",    # the group the LOCAL sudoers grant names; it means nothing on a remote
    "lgsm-command",      # run_as_game_user picks the transport itself and never routes this here
    "cron-run-now",      # run_cron_job_now picks the transport itself, like lgsm-command
    "adopt-game-processes",  # the panel's OWN cgroup, which only exists on the panel's host
    "terminal-scope",    # the panel's local terminal; a remote shell is not in the panel's cgroup
    "lgsm-discover",     # called through _exec_local_argv directly, never via run_privileged
    "panel-db-repair",   # the panel's own database, which only exists on the panel's own host
    "panel-restore",     # likewise — restoring the panel onto another machine is not a thing
    "tls-le-copy",       # the panel's own HTTPS certificate, in the panel's own data/ssl
    "panel-self-update", # the panel's own checkout
    "tailscale-install", # bootstrapping a remote's tailscale goes through its own SSH flow
    # Tailscale on the panel's OWN host, which goes through the helper so it can refuse what it
    # should. A remote's Tailscale is the remote flow's (ssh_manager), unchanged by these.
    "tailscale-release-operator",
    "tailscale-ssh",
    "panel-port-record",
    "tailscale-serve-off",
    "tailscale-serve-status",
    # Two-sided callers: the remote half is a dedicated builder, not this table.
    "write-file",        # write_root_file() -> remote_write_command() when not local
    "content-cron-write",# write_content_cron() -> remote_content_cron_command() when not local
    "root-crontab-write",# write_root_crontab() -> remote_root_crontab_write_command() when not local
    "game-file-read",    # the file browser's download: is_local_server() branch in files.py
    "game-dir-tar",      # same call site as game-file-read
    "game-backup-read",  # the backup download: is_local_server() branch in cron.py
})

# Steam's crash-dump slots. The helper holds the same list as STEAM_DUMP_SLOTS and a unit test
# holds the two equal: a slot in one and not the other is a slot that fills up on exactly one
# kind of host. Written out rather than globbed, so the two lists can be compared literally.
# The panel never creates or writes in these: it only removes one, after refusing a symlink and
# checking its owner, with a removal that follows no link inside it.
STEAM_DUMP_SLOTS = ("/tmp/dumps",) + tuple("/tmp/dumps%02d" % i  # nosec B108  # NOSONAR - Steam's names, only removed
                                            for i in range(1, 10))
_STEAM_DUMP_SLOTS_SH = " ".join(shlex.quote(p) for p in STEAM_DUMP_SLOTS)


# Sets a shell variable to the number of sshd_config's first line that starts with a pattern, or to "": the
# directive's own line, commented out or not (m), and the one that opens the first Match block (n; sshd's keywords
# have no case). [ \t] in awk: what every awk a host may have reads alike.
_SSHD_LINE_SH = "%s=$(LC_ALL=C awk '%s ~ /^[ \\t]*%s/ {print NR; exit}' " + shlex.quote(SSHD_CONFIG) + "); "


def _sshd_hardening_dropin_remote(key, value):
    """The remote half of do_sshd_set_directive's drop-in write, as shell.

    Appended to the sshd_config edit in sshd-set-directive's remote rendering.

    Editing sshd_config alone is a no-op on a stock Ubuntu cloud image: its sshd_config Includes
    sshd_config.d as the FIRST directive, sshd keeps the first value it obtains, and
    50-cloud-init.conf says `PasswordAuthentication yes`. The helper has written a 00- drop-in on
    the panel host since that was found, but every REMOTE host — the normal case — still got only
    the sshd_config edit, so bootstrap's sshd -T check reported "NOT IN EFFECT" and left password
    SSH open. Same rules as the helper: only where sshd_config Includes sshd_config.d, a
    read-modify-write that keeps only SSHD_DIRECTIVES keys (the last value per key, as the helper's
    dict does), sorted in byte order, the helper's header, mode 0600, replaced atomically. key and
    value are the closed SSHD_DIRECTIVES pair check_args enforced.
    """
    d = os.path.dirname(SSHD_HARDENING_DROPIN)
    return (
        "; if grep -qiE '^[[:space:]]*Include[[:space:]]+[^[:space:]]*sshd_config[.]d' %(cfg)s; "
        "then d=%(d)s; f=%(f)s; "
        "{ [ -d \"$d\" ] || mkdir -m 755 \"$d\"; } && t=$(mktemp \"$d/.panel-XXXXXX\") && "
        "{ printf '%%s' %(hdr)s; "
        "{ [ -f \"$f\" ] && cat \"$f\"; } | awk -v k=%(k)s -v v=%(v)s -v ok=%(ok)s "
        "'BEGIN { n = split(ok, a, \" \"); for (i = 1; i <= n; i++) want[a[i]] = 1 } "
        "NF >= 2 && ($1 in want) { key = $1; sub(/^[ \\t]*[^ \\t]+[ \\t]+/, \"\"); "
        "sub(/[ \\t\\r]+$/, \"\"); held[key] = $0 } "
        "END { held[k] = v; for (x in held) print x \" \" held[x] }' | LC_ALL=C sort; } "
        "> \"$t\" && chmod 600 \"$t\" && mv -f \"$t\" \"$f\"; fi"
        % {"cfg": shlex.quote(SSHD_CONFIG), "d": shlex.quote(d),
           "f": shlex.quote(SSHD_HARDENING_DROPIN), "hdr": shlex.quote(SSHD_HARDENING_HEADER),
           "k": shlex.quote(key), "v": shlex.quote(value),
           "ok": shlex.quote(" ".join(sorted(SSHD_DIRECTIVES)))})


def _nodesource_setup_remote(a):
    """The remote form of nodesource-setup: install.sh's nodesource_setup, as one root shell.

    The add-host bootstrap ran `curl -fsSL https://deb.nodesource.com/setup_lts.x | bash -` as
    root: whoever could serve that one URL — a compromised web host, or anything able to alter the
    fetch — ran code as root on every remote being prepared, with nothing checked. What that script
    does is small and fixed, so it is done here instead, and the one thing fetched — the signing
    key — is trusted only if the file holds exactly ONE primary key and it has the pinned
    fingerprint ("includes" would not do: the real key plus a second one would have apt trust
    both). Packages are then verified by apt against that key, not against whatever a URL served.
    Nothing downloaded is ever executed.

    Step for step what install.sh does on the panel host, reading the same values (a unit gate
    compares them): amd64/arm64 only, gnupg installed if gpg is missing, the key checked in a
    throwaway GNUPGHOME, dearmored into the keyring, an older setup script's one-line
    nodesource.list removed (it would name the same repo a second time), a deb822 source restricted
    to this architecture, an apt pin so NodeSource's nodejs wins over the distro's, and `apt-get
    update`. It fails having trusted nothing if the key is wrong, and says which step failed.
    Every path and value is a module constant read at call time, never an argument.
    """
    q = shlex.quote
    src_dir = os.path.dirname(NODESOURCE_SOURCES)
    # install.sh's two printf formats, byte for byte; the values go in as arguments.
    source = ("'Types: deb\\nURIs: https://deb.nodesource.com/node_%s.x\\nSuites: nodistro\\n"
              "Components: main\\nArchitectures: %s\\nSigned-By: %s\\n'")
    pin = "'Package: nodejs\\nPin: origin deb.nodesource.com\\nPin-Priority: 600\\n'"
    count_pub = "awk -F: '$1==\"pub\"{n++} END{print n+0}'"
    first_fpr = "awk -F: '$1==\"fpr\"{print $10; exit}'"
    return "; ".join([
        'a=$(dpkg --print-architecture 2>/dev/null)',
        'case "$a" in amd64|arm64) ;; *) echo "NodeSource builds Node.js for amd64 and arm64 only,'
        + ' not \\"$a\\""; exit 1 ;; esac',
        "command -v gpg >/dev/null 2>&1 || DEBIAN_FRONTEND=noninteractive apt-get install -y gnupg"
        + " >/dev/null 2>&1",
        # Said separately: without gpg every key would fail the check below, and "not the pinned
        # key" would then be the wrong reason to give.
        'command -v gpg >/dev/null 2>&1 || { echo "gpg is missing and could not be installed, so'
        + ' NodeSource\'s signing key cannot be checked - nothing was trusted"; exit 1; }',
        # The trap first, so every exit after a mktemp removes what it made: set after both, a failed
        # `mktemp -d` left the key file behind. ${x:+"$x"}: nothing is named before its mktemp ran.
        'k=; g=',
        "trap 'rm -rf -- ${k:+\"$k\"} ${g:+\"$g\"}' EXIT",
        'k=$(mktemp) || exit 1',
        # The dearmored key goes inside the private "$g" (install.sh's form does the same): a name
        # beside the mktemp file in /tmp is one another account could plant first as a link.
        'g=$(mktemp -d) || exit 1',
        'curl --proto "=https" -fsSL --connect-timeout 15 --max-time 60 %s -o "$k" || { echo "Could not download'
        ' NodeSource\'s signing key"; exit 1; }' % q(NODESOURCE_KEY_URL),
        'l=$(GNUPGHOME="$g" gpg --batch --with-colons --show-keys "$k" 2>/dev/null)',
        '{ [ "$(printf \'%s\\n\' "$l" | ' + count_pub + ')" = 1 ] && '
        '[ "$(printf \'%s\\n\' "$l" | ' + first_fpr + ')" = ' + q(NODESOURCE_FINGERPRINT) + ' ]; }'
        ' || { echo "NodeSource\'s signing key is not the pinned key ' + NODESOURCE_FINGERPRINT
        + ' - nothing was trusted"; exit 1; }',
        'GNUPGHOME="$g" gpg --batch --yes --dearmor -o "$g/key.gpg" "$k" 2>/dev/null && '
        'install -d -m 0755 ' + q(os.path.dirname(NODESOURCE_KEYRING)) + ' && '
        'install -m 0644 "$g/key.gpg" ' + q(NODESOURCE_KEYRING)
        + ' || { echo "Could not install NodeSource\'s signing key"; exit 1; }',
        'rm -f ' + q(os.path.join(src_dir, "nodesource.list")),
        "printf %s %s \"$a\" %s > %s" % (source, q(NODESOURCE_NODE_MAJOR), q(NODESOURCE_KEYRING),
                                          q(NODESOURCE_SOURCES))
        + ' || { echo "Could not write the NodeSource source"; exit 1; }',
        "printf %s > %s" % (pin, q(NODESOURCE_PREFS))
        + ' || { echo "Could not write the NodeSource apt pin"; exit 1; }',
        'apt-get update -qq >/dev/null 2>&1 || { echo "apt could not read NodeSource\'s'
        + ' repository"; exit 1; }',
        'echo "NodeSource repository configured (Node.js %s.x, key %s)"'
        % (NODESOURCE_NODE_MAJOR, NODESOURCE_FINGERPRINT),
    ])


def _gamedig_install_remote(a):
    """The remote form of gamedig-install, as one root shell.

    It writes tools/gamedig's three files into GAMEDIG_DIR, then runs install-gamedig.sh there.

    It replaces `npm install -g --ignore-scripts gamedig@5`, which installed whatever 5.x release
    and whatever versions of gamedig's ~50 floating dependencies the registry served that day. The
    lockfile pins every package to a version and a sha512 that `npm ci` checks, and the script
    builds the new tree beside the old one and switches to it only once it runs (see its header).

    The files come from the panel's own checkout, read when the command is built. On a remote that
    is no new trust: the panel already runs `sudo bash -c` there. Each is base64 on the wire, so no
    byte of it is shell syntax, and each lands through a temporary file and a rename, so the weekly
    cron never runs a half-written script. A file missing from the checkout sends a command that
    says so and fails, rather than raising out of the bootstrap. Every path is a module constant.
    """
    q = shlex.quote
    files = []
    for name, mode in GAMEDIG_FILES:
        try:
            with open(os.path.join(GAMEDIG_SRC, name), "rb") as fh:
                data = fh.read()
        except OSError:
            return ('echo %s; exit 1'
                    % q("The panel's checkout has no tools/gamedig/%s, so gamedig was not installed"
                        % name))
        files.append((name, mode, base64.b64encode(data).decode("ascii")))
    parts = ["umask 022", "d=%s" % q(GAMEDIG_DIR),
             'mkdir -p "$d" && chmod 755 "$d" || { echo "Could not create $d"; exit 1; }']
    for name, mode, b64 in files:
        parts.append(
            't=$(mktemp "$d/.push.XXXXXX") && printf %%s %s | base64 -d > "$t" && chmod %o "$t" '
            '&& mv -f "$t" "$d/%s" || { rm -f "$t"; echo "Could not write $d/%s"; exit 1; }'
            % (q(b64), mode, name, name))
    parts.append('"$d/install-gamedig.sh" 2>&1')
    return "; ".join(parts)


# Under the caller's 10 s (ssh_manager.gmod's gmod-mount-read call), so the read ends on the host.
_R30A_MOUNT_READ_S = 8


def _r29a_gmod_mount_read_remote(user, qpath):
    """The remote form of gmod-mount-read: the account's `cat` of mount.cfg (`qpath`, quoted).

    rc 0 with the file, or rc 0 and nothing when there is no file, which is "no mounts"; any other
    failure keeps cat's (or runuser's) non-zero rc, which gmod_current_mounts reads as "unknown".
    The `[ -e ]`/`[ -L ]` tests run only after cat failed, so a readable file is read once.
    Under `timeout`: a FIFO the account parks at that name blocked cat's open with no end, past
    the caller's own deadline (gmod.py waits 10 s), and every later read left one more blocked
    process on the host. timeout's rc 124 is a failed read, "unknown", as the helper's refusal of
    a file that is not regular is.
    """
    return ("runuser -u %s -- timeout %d cat %s 2>/dev/null || { _r=$?; [ ! -e %s ] && [ ! -L %s ] "
            "|| (exit $_r); }" % (shlex.quote(user), _R30A_MOUNT_READ_S, qpath, qpath, qpath))


def _cron_journal_account_remote(a):
    """The remote form of journal-cron-account: the helper's read and filter, as journalctl | awk.

    The account is matched as a FIXED string (awk's index(), never a pattern), only on an entry's
    first line (its epoch in column 0), and only in lines up to CRON_JOURNAL_LINE_MAX. The first
    line of each command is printed, which is its newest run in the span; awk exits after
    CRON_JOURNAL_MATCHES of the account's lines, and journalctl stops at its next write, or at
    CRON_JOURNAL_BUDGET seconds (`timeout`). LC_ALL=C makes gawk count bytes.
    """
    return ("timeout %d %s 2>/dev/null | LC_ALL=C awk -v m=%s -v n=%d -v w=%d "
            "'length($0) <= w && /^[0-9]+(\\.[0-9]+)?[ \\t]/ && (i = index($0, m)) { "
            "k = substr($0, i); if (!(k in s)) { s[k] = 1; print } if (++c >= n) exit }'"
            % (CRON_JOURNAL_BUDGET, shlex.join(cron_journal_account_argv(a[1])),
               shlex.quote("(%s) CMD " % a[0]), CRON_JOURNAL_MATCHES, CRON_JOURNAL_LINE_MAX))


# A rootless container's user namespace: each account that runs add-ons holds a range this size of
# subordinate uids and gids, the size Podman's rootless tutorial and useradd's SUB_UID_COUNT give.
# A new range starts after every range either file already holds, and never below ADDON_SUBID_MIN
# (useradd's SUB_UID_MIN), so two accounts never share an id. The helper holds the same constants.
ADDON_SUBID_COUNT = 65536
ADDON_SUBID_MIN = 100000
ADDON_SUBID_LAST = 4294967294


def _addon_prepare_remote(a):
    """The remote form of addon-account-prepare: the helper's do_addon_account_prepare, as shell.

    A range is added only to the file that lacks one for the account (by name or by uid, holding at
    least ADDON_SUBID_COUNT ids); the new range starts after every range in either file. Then the
    account lingers. Prints subids=added or subids=present, then linger=on. All under a lock on /etc
    (two installs at once picked one range); a range overlapping another account's is taken back.
    """
    return ("exec 9</etc && flock 9 || exit 1; u=%s; n=%d; uid=$(id -u \"$u\") || exit 1; "
            "has() { awk -F: -v u=\"$u\" -v i=\"$uid\" -v n=\"$n\" "
            "'($1 == u || $1 == i) && $3 ~ /^[0-9]+$/ && $3 + 0 >= n { f = 1 } END { exit !f }' "
            "\"$1\" 2>/dev/null; }; "
            "s=$(cat /etc/subuid /etc/subgid 2>/dev/null | awk -F: -v m=%d "
            "'$2 ~ /^[0-9]+$/ && $3 ~ /^[0-9]+$/ { e = $2 + $3; if (e > m) m = e } END { printf \"%%.0f\", m }'); "
            "e=$((s + n - 1)); [ \"$e\" -le %d ] || { echo 'no free subordinate id range' >&2; exit 1; }; "
            "f=''; d=''; has /etc/subuid || { f=\"$f --add-subuids $s-$e\"; d=\"$d --del-subuids $s-$e\"; }; "
            "has /etc/subgid || { f=\"$f --add-subgids $s-$e\"; d=\"$d --del-subgids $s-$e\"; }; "
            "if [ -n \"$f\" ]; then usermod $f \"$u\" || exit 1; "
            "if cat /etc/subuid /etc/subgid 2>/dev/null | awk -F: -v u=\"$u\" -v i=\"$uid\" -v s=\"$s\" -v e=\"$e\" "
            "'$1 != u && $1 != i && $2 ~ /^[0-9]+$/ && $3 ~ /^[0-9]+$/ && $2 + 0 <= e + 0 && $2 + $3 - 1 >= s + 0 "
            "{ f = 1 } END { exit !f }'; then usermod $d \"$u\"; echo 'new range overlaps another account; undone' >&2; exit 1; fi; "
            "echo subids=added; else echo subids=present; fi; "
            "loginctl enable-linger \"$u\" && echo linger=on"
            % (shlex.quote(a[0]), ADDON_SUBID_COUNT, ADDON_SUBID_MIN, ADDON_SUBID_LAST))


# How long addon-account-release waits for the account's user manager to stop, and the lowest uid it
# removes a user journal and Podman's /tmp folders for (the helper's same constants).
ADDON_MANAGER_STOP_TIMEOUT = 75
ADDON_FORGET_MIN_UID = 1000


def _addon_release_remote(a):
    """The remote form of addon-account-release: the helper's do_addon_account_release, as shell.

    Lingering off, then the account's user manager stopped (waited for, at most
    ADDON_MANAGER_STOP_TIMEOUT seconds) and its failed state cleared; then, for a uid of at least
    ADDON_FORGET_MIN_UID, Podman's two /tmp folders when they are real folders it owns and, with
    `forget` (an uninstall), its user journal files (rotated first only when an active
    user-<uid>.journal is there: rotation is system-wide) and its tmux and JVM folders in /tmp. Prints linger=off, manager=stopped or
    manager=stop-failed, then forgotten=<count>.
    """
    forget = ("j=''; for f in /var/log/journal/*/user-\"$uid\".journal /run/log/journal/*/user-\"$uid\".journal; do "
              "[ -f \"$f\" ] && [ ! -L \"$f\" ] && j=1; done; [ -n \"$j\" ] && journalctl --rotate >/dev/null 2>&1; "
              "for f in /var/log/journal/*/user-\"$uid\".journal /var/log/journal/*/user-\"$uid\"@*.journal* "
              "/run/log/journal/*/user-\"$uid\".journal /run/log/journal/*/user-\"$uid\"@*.journal*; do "
              "if [ -f \"$f\" ] && [ ! -L \"$f\" ]; then rm -f -- \"$f\" && n=$((n + 1)); fi; done; "
              + orphan_journals_sh(ADDON_FORGET_MIN_UID) + account_tmp_sh() if a[1] == "forget" else "")
    return ("u=%s; uid=$(id -u \"$u\") || exit 1; loginctl disable-linger \"$u\" || exit 1; echo linger=off; "
            "if timeout %d systemctl stop \"user@$uid.service\"; then m=stopped; else m=stop-failed; fi; "
            "systemctl reset-failed \"user@$uid.service\" 2>/dev/null; echo \"manager=$m\"; n=0; "
            "if [ \"$uid\" -ge %d ] 2>/dev/null; then %s"
            "for d in /tmp/podman-run-\"$uid\" /tmp/containers-user-\"$uid\"; do "
            "if [ -d \"$d\" ] && [ ! -L \"$d\" ] && [ \"$(stat -c %%u \"$d\")\" = \"$uid\" ]; then "
            "rm -rf --one-file-system -- \"$d\" && n=$((n + 1)); fi; done; fi; echo \"forgotten=$n\""
            % (shlex.quote(a[0]), ADDON_MANAGER_STOP_TIMEOUT, ADDON_FORGET_MIN_UID, forget))


def _f2b_log_lines_remote(a):
    """The remote form of f2b-log-lines: the helper's read, and the helper's ceiling, in one awk.

    A remote has no helper, so this keeps the zcat|awk read — but only the READ half; the tallying
    is the shared Python on both transports. The awk filters by date, keeps the Ban/Found lines,
    and counts the bytes of the answer as the helper does (the lines joined by newlines): up to
    AND INCLUDING F2B_LOG_MAX_BYTES it prints them and exits 0, and one byte past it it says so on
    stderr and exits 3, which the callers read as "cut, so unread" (system_ops._f2b_unread). They
    used to guess that from the answer's length — anything within 64 KB of the transport's cap —
    which threw away a complete log just under it.

    One awk, and nothing after it: a pipeline's status is its last command's, so the exit 3 is what
    the caller sees. Unlike the grep it replaces, awk exits 0 when nothing matches (a quiet week is
    not a failed read, which the callers would answer None) and non-zero when it fails. LC_ALL=C
    makes gawk count bytes, not characters; mawk always does.
    """
    return ("zcat -f %s 2>/dev/null | LC_ALL=C awk -v c=%s -v m=%d '"
            "$1 >= c && /\\[[A-Za-z0-9._-]+\\] (Ban|Found) [0-9a-fA-F:.]+/ { "
            "n += length($0) + s; s = 1; if (n > m) { print \"f2b-log-lines: the log passed \" m "
            "\" bytes; truncated, so it must be treated as unread\" > \"/dev/stderr\"; exit 3 } "
            "print }'" % (F2B_LOG_GLOB, shlex.quote(a[0]), F2B_LOG_MAX_BYTES))


# The files ufw-stored-rules prints, in order (the helper's FWA_STORED_PATHS).
FWA_STORED_PATHS = ("/etc/default/ufw", "/etc/ufw/ufw.conf", "/etc/ufw/user.rules", "/etc/ufw/user6.rules")


# ufw handles IPv6 only where the kernel has it (ufw's backend.use_ipv6 tests this path exists). The
# remote form ends with a line for it, so the panel learns it in the same read as IPV6=.
FWA_KERNEL_V6_PATH = "/proc/sys/net/ipv6"


def _fwa_ufw_stored_remote(a):
    """The remote form of ufw-stored-rules: each file after a "==> <path> <==" line, or exit 1.

    The helper's contract (do_fwa_ufw_stored): every file or none, so a listing that stopped
    part-way is never read as "no rules". Collected first and printed only once all were read.
    The paths are this module's constants. Last, after "==> /proc/sys/net/ipv6 <==", `yes` or `no`:
    whether the kernel has IPv6 (firewall._fwa_cut_kernel_v6 reads it off before the files are split).
    """
    return ("nl='\n'; o=''; for f in %s; do c=$(cat -- \"$f\" && echo x) || "
            "{ echo \"ufw-stored-rules could not read $f\" >&2; exit 1; }; c=${c%%x}; "
            "case \"$c\" in ''|*\"$nl\") ;; *) c=\"$c$nl\" ;; esac; "
            "o=\"$o==> $f <==$nl$c\"; done; k=no; [ -e %s ] && k=yes; "
            "printf '%%s==> %%s <==\\n%%s\\n' \"$o\" %s \"$k\""
            % (" ".join(shlex.quote(p) for p in FWA_STORED_PATHS), shlex.quote(FWA_KERNEL_V6_PATH),
               shlex.quote(FWA_KERNEL_V6_PATH)))


# The exit status of a ufw-delete-num-if that found rule <n> changed and deleted nothing — the
# helper's UFW_RULE_MOVED. ufw itself exits 0 or 1, so this cannot be mistaken for its answer.
UFW_RULE_MOVED = 3


def _ufw_delete_num_if_remote(a):
    """The remote form of ufw-delete-num-if: read, compare and delete in one shell on the host.

    The awk is the helper's _ufw_numbered_rule: the line whose "[ n]" is n, the prefix dropped and
    every run of whitespace collapsed to one space (`$1 = $1` rebuilds the record with single
    spaces and no ends). A failed read keeps ufw's own status — 127 is "ufw is not installed" to
    the callers. The number passed _rulenum and the text _ufw_rule_text, and the text is quoted
    anyway, so neither can be anything but data to the shell.
    """
    return ("r=$(ufw status numbered 2>&1); rc=$?; "
            "[ \"$rc\" = 0 ] || { printf '%%s\\n' \"$r\"; exit \"$rc\"; }; "
            "t=$(printf '%%s\\n' \"$r\" | awk -v n=%s "
            "'match($0, /^[ \\t]*\\[[ \\t]*[0-9]+\\]/) { k = substr($0, RSTART, RLENGTH); "
            "gsub(/[^0-9]/, \"\", k); if (k + 0 == n + 0) { "
            "sub(/^[ \\t]*\\[[ \\t]*[0-9]+\\][ \\t]*/, \"\"); $1 = $1; print; exit } }'); "
            "if [ \"$t\" = %s ]; then yes | ufw delete %s 2>&1; "
            "else echo 'ufw-delete-num-if: rule %s is no longer the rule that was checked; "
            "nothing was deleted'; exit %d; fi"
            % (a[0], shlex.quote(a[1]), a[0], a[0], UFW_RULE_MOVED))


# The remote form of restart-flags, with the helper's contract (do_restart_flags): each flagged
# home's flag path, `?<name>` for a home root cannot look in, and a non-zero exit only when /home
# itself cannot be listed. It was `ls -1d /home/*/.restart-pending 2>/dev/null || true`: the
# glob's last component is literal, so bash lstats each candidate, an EACCES home (NFS
# root_squash, FUSE without allow_root) simply dropped out of the expansion, and `|| true` made
# that a confident "no flag" with rc 0 — written over the server's banner. A flag that is not
# there in a home the shell can enter (cd needs the same search permission lstat does) is absent;
# a home it cannot enter is unread. `-L` as well as `-e`: a dangling link is a flag, as the
# helper's lstat answers it. Names are held to the helper's alphabet, which also drops the glob's
# own unexpanded `*/` when /home is empty.
_R18B_RESTART_FLAGS_REMOTE = (
    "cd %s && ls -A >/dev/null || exit 1; "
    "for d in */; do n=${d%%/}; case $n in ''|*[!A-Za-z0-9._-]*) continue;; esac; "
    "f=%s/$n/.restart-pending; "
    "if [ -e \"$f\" ] || [ -L \"$f\" ]; then printf '%%s\\n' \"$f\"; "
    "elif ! (cd -- \"$n\") 2>/dev/null; then printf '?%%s\\n' \"$n\"; fi; "
    "done" % (HOME_ROOT, HOME_ROOT))


# The remote renderings of the SECRET_STDIN verbs, naming the mktemp file "$f" that holds the secret.
def _r22a_content_cron_path(user):
    """/etc/cron.d's file for one content user's weekly update cron.

    Debian's cron (Ubuntu's) skips every cron.d file whose name holds anything but letters, digits,
    `_` and `-` (the run-parts rule), and an account name may hold a `.`: a content box adopted
    from an existing `my.srcds` account got an update cron that never ran. Such a name is written
    as `--` and its hex instead; no account name starts with `-`, so the two forms never meet.
    The same rule is in tools/panel-helper; the two must agree.
    """
    if "." in user:
        return "%s--%s" % (CONTENT_CRON_PREFIX, user.encode().hex())
    return "%s-%s" % (CONTENT_CRON_PREFIX, user)


_SECRET_REMOTE = {
    "pro-attach": lambda a: "pro attach --attach-config \"$f\"",
    "tailscale-up-key": lambda a: (shlex.join(ts_up_argv(a[1], a[2], a[3], control=_r40_control(a, 4)))
                                   + " --auth-key \"file:$f\""),
}


def _r13b_probe_as_remote(user, test):
    """Render a remote probe verb: `test`, run as `user`.

    Exit 0 / 1 as the test answers, 1 when no account has that name (the helper's _probe_rc
    answer), and 2 when the account exists but the test could not be run as it.
    """
    u = shlex.quote(user)
    # if/then, not `a || exit 1`: a rendering with a `||` in it reads, to part05's gate, as one
    # that may end in a succeeding `||` (the `&& echo Y || echo N` that always exited 0).
    return ("if ! id -u -- {u} >/dev/null 2>&1; then exit 1; fi; "
            "if runuser -u {u} -- {t}; then exit 0; fi; "
            "if runuser -u {u} -- true; then exit 1; fi; exit 2").format(u=u, t=test)


# The keep-installed step of a remote full-upgrade, for bash (`< <(…)`): leaves `$po` holding the
# apt options that keep, for this run only, every package the host's pinning would DOWNGRADE, `$kept`
# naming them, `$kd` the temp dir to remove, and `$kw` saying why the check could not run (empty when
# it ran). The keeps go first and the host's /etc/apt/preferences after them: apt takes a version's
# FIRST matching record. The helper's _r33_keep_installed_opts does the same on the panel host; see
# its docstring. Shared by os-update-run and apt-full-upgrade so the two cannot drift.
# The check never stops the upgrade: no temp dir, no dpkg, or a simulation that failed or ran past
# its time leaves `$po` empty, so apt runs as before the keep existed, and `$kw` says so. A failed
# simulation used to read as an empty plan, the same as "no downgrade", with nothing said, and one
# that hung held the whole update with it (review 1022a).
_R34J_SIM_SECONDS = 600
_R34A_KEEP_SH = (
    "kd=$(mktemp -d 2>/dev/null); po=''; kept=''; kw=''; "
    "if [ -z \"$kd\" ] || [ ! -d \"$kd\" ]; then kd=''; kw='no temp dir'; "
    "elif ! command -v dpkg >/dev/null 2>&1; then kw='no dpkg'; "
    "elif ! env -u LANGUAGE LC_ALL=C.UTF-8 timeout " + str(_R34J_SIM_SECONDS) + " apt-get -s"
    " -o Debug::NoLocking=1 full-upgrade > \"$kd/plan\" 2>/dev/null; then"
    " kw='the simulation failed or timed out'; "
    # Every write to the file is tested, as install.sh's: one that failed (a full /tmp, Debian 13's
    # tmpfs) left `$po` naming a file without the host's own records, so this run ignored the
    # operator's pins. A failed write means no keep, `$kw` saying why, and apt as before.
    "else pf=$kd/preferences; "
    "if ! : 2>/dev/null > \"$pf\"; then kw='its preferences file could not be written'; fi; "
    "while [ -z \"$kw\" ] && read -r p o n; do "
    "if dpkg --compare-versions \"$n\" lt \"$o\"; then "
    "if ! printf 'Package: %s\\nPin: version %s\\nPin-Priority: 32000\\n\\n' \"$p\" \"$o\" 2>/dev/null >> \"$pf\"; "
    "then kw='its preferences file could not be written'; fi; "
    "kept=\"$kept $p $o,\"; fi; "
    "done < <(sed -n 's/^Inst \\([^ ]*\\) \\[\\([^] ]*\\)\\] (\\([^ ]*\\) .*/\\1 \\2 \\3/p' \"$kd/plan\"); "
    # The host's own records AFTER the keeps (the helper's _r33_keep_installed_opts says why).
    "if [ -z \"$kw\" ] && [ -f /etc/apt/preferences ] && ! cat /etc/apt/preferences 2>/dev/null >> \"$pf\"; "
    "then kw='its preferences file could not be written'; fi; "
    "if [ -z \"$kw\" ]; then po=\"-o Dir::Etc::Preferences=$pf\"; else kept=''; fi; fi; ")
# The line saying the check could not run (the helper's _r34a_keep_installed_soft writes the same).
_R34J_KEEP_SKIPPED = ("[ -n \"$kw\" ] && echo \"Could not check for packages apt would downgrade ($kw);"
                      " running the upgrade as before.\"")
_R34A_KEPT_SAID = ("Kept at the installed version (this host's apt pinning would DOWNGRADE them, which "
                   "the panel never does by itself; run apt by hand if you want that)")
# Upgrade verbs whose remote form keeps such packages (the helper's _R34A_KEEP_INSTALLED_VERBS).
_R34A_KEEP_INSTALLED_VERBS = frozenset({"apt-full-upgrade"})


# The snapshot verbs' answer when they keep a snapshot that differs from the drop-in (_r35b_snapshot_sh).
R35J_SNAPSHOT_HELD = 3
# What a snapshot verb that answered 0 printed: it copied a drop-in, or there was none (and no snapshot
# is left). change_ssh_port's "restore could not be confirmed" message depends on which: "the previous
# one is kept at <bak>" is untrue when there was no drop-in, and the step that recovers that host is to
# remove the drop-in. A helper too old to print either says neither, and the message names both cases.
R36B_SNAP_COPIED = "SNAPSHOT=copied"
R36B_SNAP_NONE = "SNAPSHOT=none"


def _r35b_snapshot_sh(dropin, bak):
    """The SSH port move's snapshot of `dropin` at `bak`, as shell: exit 0 only when `bak` is exactly it.

    The helper's do_sshd_backup does the same on the panel host. A drop-in is copied whole (to a temp
    name, then renamed over `bak`) with its mode; no drop-in removes any `bak` an earlier move left, so
    the restore's "no snapshot: remove the drop-in" holds. This was `[ -f D ] && cp -f D B || true`:
    a copy that failed (a full disk) exited 0 with no snapshot or half of one, a stale snapshot was put
    back by a later undo, and either way the undo took sshd off ports it served before the move.

    A snapshot already there that DIFFERS from the drop-in is kept, and the verb answers
    R35J_SNAPSHOT_HELD: an earlier move neither committed nor confirmed its revert (or its discard
    failed after it committed), so the snapshot may be the last good copy. Whatever `sshd -t` says:
    on a socket-activated host it never reads the drop-in. One IDENTICAL to the drop-in is what every
    confirmed restore leaves (the restore copies and keeps it), so it is replaced as usual; holding
    on `sshd -t` alone refused every move over an unrelated sshd_config error (review 1022b, L1/L2).
    `cmp` failing to read either file counts as differing.

    Answering 0 it prints R36B_SNAP_COPIED or R36B_SNAP_NONE (which of the two it did), and nothing
    else; the exit status is still the copy's or the removal's own.
    """
    d, b, t = (shlex.quote(x) for x in (dropin, bak, bak + ".tmp"))
    return ("if [ -f {d} ]; then if [ -f {b} ] && ! cmp -s {d} {b}; then r={held}; else "
            "rm -f {t} && cp -fp {d} {t} && mv -f {t} {b}; r=$?; rm -f {t}; "
            "[ \"$r\" = 0 ] && echo {copied}; fi; ( exit \"$r\" ); "
            "else rm -f {b}; r=$?; [ \"$r\" = 0 ] && echo {none}; ( exit \"$r\" ); fi"
            ).format(d=d, b=b, t=t, held=R35J_SNAPSHOT_HELD, copied=R36B_SNAP_COPIED, none=R36B_SNAP_NONE)


def _r35j_restore_sh(dropin, bak):
    """The SSH port move's restore of `dropin` from `bak`, as shell; running it twice is running it once.

    The snapshot is COPIED back (to a temp name, renamed over the drop-in, mode kept) and stays where
    it is; no snapshot removes the drop-in (there was none before the move). It used to MOVE the
    snapshot back, so a second run, after a first whose answer was lost, deleted the drop-in it had
    just restored. Mirrors the helper's do_sshd_restore. The next move's snapshot replaces `bak`.
    """
    d, b, t = (shlex.quote(x) for x in (dropin, bak, dropin + ".tmp"))
    return ("if [ -f {b} ]; then rm -f {t} && cp -fp {b} {t} && mv -f {t} {d}; r=$?; rm -f {t}; "
            "( exit \"$r\" ); else rm -f {d}; fi").format(d=d, b=b, t=t)


_REMOTE_ACTIONS = {
    "sshd-backup-dropin": lambda a: _r35b_snapshot_sh(SSHD_DROPIN, SSHD_DROPIN_BAK),
    "sshd-restore-dropin": lambda a: _r35j_restore_sh(SSHD_DROPIN, SSHD_DROPIN_BAK),
    "sshd-discard-backup": lambda a: "rm -f %s" % shlex.quote(SSHD_DROPIN_BAK),
    # Steam's ten crash-dump slots, as shell. The helper does this in Python on the panel's own
    # host; a REMOTE host has no helper to call, and without an entry here the verb rendered to an
    # empty command — which ran, printed nothing and returned 0, so every caller was told the
    # sweep had succeeded when nothing had been swept. The slots then filled exactly as they do
    # with no sweep at all, and SteamCMD stopped working on that host at ten accounts.
    #
    # Same rules as do_steam_dumps_sweep, because the two have to agree: a fixed path list, never
    # follow a symlink (-L before -d is not enough on its own, so both are checked), remove only a
    # slot whose owner IS the named account or is definitely gone, and FAIL CLOSED — `getent`
    # answers 2 for "no such key" and other non-zero codes for "could not look", so only 2 counts
    # as an orphan. Anything else keeps the directory.
    # One format string with an explicit tuple: '%' binds tighter than both '+' and the implicit
    # concatenation of adjacent literals, so splitting this across operators silently changes which
    # substring each argument lands in.
    "steam-dumps-sweep": lambda a: (
        'u=%s; tu=$(id -u "$u" 2>/dev/null || echo ""); freed=0; held=0; '
        'for d in %s; do '
        '[ -L "$d" ] && continue; [ -d "$d" ] || continue; '
        'o=$(stat -c %%u "$d" 2>/dev/null) || { held=$((held+1)); continue; }; '
        'if [ -n "$tu" ] && [ "$o" = "$tu" ]; then rm -rf "$d" && freed=$((freed+1)); continue; fi; '
        'getent passwd "$o" >/dev/null 2>&1; rc=$?; '
        'if [ "$rc" = 2 ]; then rm -rf "$d" && freed=$((freed+1)); else held=$((held+1)); fi; '
        'done; echo "freed=$freed held=$held slots=%d"'
    ) % (shlex.quote(a[0]), _STEAM_DUMP_SLOTS_SH, len(STEAM_DUMP_SLOTS)),
    # Same story: on a remote host this rendered to nothing, so the Steam licence was never
    # preseeded and the package never installed — while the caller read rc 0 as "steamcmd is
    # present". LinuxGSM fetches its own copy into the game user's home, which is why this went
    # unnoticed; it is still a verb that claimed to have done something it had not.
    "steamcmd-install": lambda a: (
        "printf '%s\n%s\n' 'steam steam/question select I AGREE' 'steam steam/license note ' "
        "| debconf-set-selections; "
        "DEBIAN_FRONTEND=noninteractive apt-get install -y steamcmd:i386 steamcmd "
        "|| DEBIAN_FRONTEND=noninteractive apt-get install -y steamcmd"
    ),
    "sshd-socket-backup": lambda a: _r35b_snapshot_sh(SSHD_SOCKET_DROPIN, SSHD_SOCKET_DROPIN_BAK),
    "sshd-socket-restore": lambda a: _r35j_restore_sh(SSHD_SOCKET_DROPIN, SSHD_SOCKET_DROPIN_BAK),
    "sshd-socket-discard": lambda a: "rm -f %s" % shlex.quote(SSHD_SOCKET_DROPIN_BAK),
    "f2b-set-sshd-ports": lambda a: (
        "if [ -f %s ]; then "
        "sed -i '/^\\[sshd\\]/,/^\\[/{s/^port *=.*/port = %s/}' %s; "
        "systemctl restart fail2ban 2>&1 || true; fi"
        % (F2B_JAIL_LOCAL, a[0], F2B_JAIL_LOCAL)),
    # The subshell is the point: it backgrounds the sleep so this command returns and the SSH
    # connection can close before the host goes down.
    "reboot-delayed": lambda a: "( sleep 2 ; reboot ) >/dev/null 2>&1 & echo scheduled",
    "tailscale-up-login": lambda a: (
        "rm -f %s ; nohup %s > %s 2>&1 & "
        "for i in $(seq 1 %d); do "
        "u=$(grep -oE %s %s | head -1) ; "
        "[ -n \"$u\" ] && { echo \"$u\" ; break ; } ; "
        "grep -qi 'success' %s && { echo ALREADY_CONNECTED ; break ; } ; "
        "sleep 1 ; done"
        % (TS_UP_LOG, shlex.join(ts_up_argv(a[0], a[1], control=_r40_control(a, 2))), TS_UP_LOG,
           TS_UP_POLL_SECONDS, shlex.quote(_r40_login_ere(_r40_control(a, 2))), TS_UP_LOG, TS_UP_LOG)),
    "os-update-run": lambda a: (
        "setsid bash -c %s </dev/null >/dev/null 2>&1 & echo %s"
        % (shlex.quote((
            ": > {L} 2>/dev/null || true; "
            "echo \"=== OS update started $(date) ===\" >> {L} 2>&1; "
            "export DEBIAN_FRONTEND=noninteractive; "
            "apt-get update -o APT::Update::Error-Mode=any >> {L} 2>&1; "
            "ur=$?; [ $ur -eq 0 ] || echo \"" + R1231_STALE_LISTS + "\" >> {L}; "
            # Packages the upgrade would DOWNGRADE (the host's own pinning prefers an older
            # version) are kept at the installed version for this run: under -y apt refuses the
            # whole run otherwise, and the panel never downgrades by itself. The helper's
            # _r33_keep_installed_opts does the same on the panel host; see its docstring.
            # No temp dir (mktemp failed): no file is written anywhere and apt runs as before.
            + _R34A_KEEP_SH + _R34J_KEEP_SKIPPED + " >> {L}; "
            "[ -n \"$kept\" ] && echo \"" + _R34A_KEPT_SAID + ":${{kept%,}}\" >> {L}; "
            "apt-get -y "
            "-o Dpkg::Options::=--force-confold -o Dpkg::Options::=--force-confdef "
            "$po full-upgrade >> {L} 2>&1; "
            # An upgrade from lists that were not refreshed is not a finished update: the job ends with that code.
            "rc=$?; [ $rc -eq 0 ] && rc=$ur; [ -n \"$kd\" ] && rm -rf \"$kd\"; "
            "apt-get -y autoremove >> {L} 2>&1 || true; echo \"{S}$rc\" >> {L} 2>&1").format(L=OS_UPDATE_LOG, S=OS_UPDATE_DONE)),
           OS_UPDATE_STARTED)),
    # `sed -i` exits 0 when its pattern matches nothing, leaving the file untouched — so on a host
    # whose sshd_config does not already carry the directive (a CIS-hardened image, a file written
    # by config management, a distro that keeps these keys only in sshd_config.d) this verb did
    # NOTHING and reported success. The bootstrap printed "Hardening SSH configuration" and the
    # host's setup log recorded PermitRootLogin / PasswordAuthentication as locked down while root
    # password login stayed whatever the image shipped with. The helper's implementation of the
    # same verb appends in that case (tools/panel-helper, do_sshd_set_directive's `if not
    # replaced` branch), so the two transports disagreed about what the verb MEANS — and only the
    # remote half lied. The pattern is the helper's too: `^#\?Key` never matched
    # `#   PasswordAuthentication yes`, which is how Ubuntu ships it.
    #
    # if/then/else rather than `grep && sed || printf`: that chain appends whenever the sed fails
    # as well, which is the precedence bug do_create_swapfile's docstring records about the shell
    # form this table replaced. Key and value are still the closed SSHD_DIRECTIVES pair checked in
    # check_args, so nothing user-shaped reaches the sed script.
    "sshd-set-directive": lambda a: (
        _SSHD_LINE_SH % ("m", "$0", "#?[ \\t]*%s([^A-Za-z0-9_]|$)" % a[0]) + _SSHD_LINE_SH % ("n", "tolower($0)", "match([^a-z0-9_]|$)")
        # Up to the first Match block only, as the helper: a line inside one is the operator's exception for
        # some users or addresses (sed changed those too), and one added after it would belong to that block.
        + "if [ -n \"$m\" ] && [ \"$m\" -lt \"${n:-$((m + 1))}\" ]; then sed -i \"${m}s/.*/%s %s/\" %s; "
        "elif [ -n \"$n\" ]; then sed -i \"${n}i %s %s\" %s; "
        # A file whose last line has no newline would otherwise get the directive glued onto it,
        # producing an sshd_config that does not parse. `$(…)` strips trailing newlines, so this
        # is empty exactly when the file already ends in one. do_sshd_set_directive guards the
        # same case with `if out and not out[-1].endswith("\n")`.
        "else { [ -n \"$(tail -c1 %s)\" ] && printf '\\n' >> %s; }; printf '%%s %%s\\n' %s %s >> %s; fi"
        % ((a[0], a[1], SSHD_CONFIG) * 2 + (SSHD_CONFIG, SSHD_CONFIG, shlex.quote(a[0]), shlex.quote(a[1]), SSHD_CONFIG))
        + _sshd_hardening_dropin_remote(a[0], a[1])),
    # As the helper's: an existing swap file is done only while it is in use, and a step that fails
    # removes the file it made (a failed swapon left 2 GB behind and the next try "succeeded"). In a
    # subshell, so its exits end this verb and nothing a caller runs after it.
    "create-swapfile": lambda a: (
        "( if [ -e {f} ] || [ -L {f} ]; then awk '{{print $1}}' /proc/swaps | grep -qxF {q} && exit 0; echo '{f} is there but is not "
        "in use as swap; remove it, or turn it on with swapon, then try again' >&2; exit 1; fi; {{ fallocate -l 2G {f} && chmod 600 {f} "
        "&& mkswap {f} && swapon {f}; }} || {{ r=$?; swapoff {f} 2>/dev/null; rm -f {f}; exit $r; }}; {{ grep -q {q} {t} || echo {l} >> {t} ; }} )"
        .format(f=SWAPFILE, q=shlex.quote(SWAPFILE), t=FSTAB, l=shlex.quote(SWAP_FSTAB_LINE))),
    # Each home is looked at AS ITS ACCOUNT (runuser), as do_content_scan does through _probe_as:
    # as root, `[ -d ]` follows a link the account made, so `~/serverfiles -> /root` answered
    # whether /root/<game> exists. A /home entry no account has, or a uid-0 one, is skipped.
    # It ends in `true`, as the helper's verb always exits 0: the loop's status was its last
    # `test`'s, so a host whose last account held no content exited 1, and the panel reads a
    # non-zero exit as a scan that did not run (gmod.detect_content_user).
    "content-scan": lambda a: (
        'for u in $(ls -1 %s 2>/dev/null); do '
        '  i=$(id -u -- "$u" 2>/dev/null) || continue; [ "$i" = 0 ] && continue; '
        '  d="%s/$u/%s"; runuser -u "$u" -- test -d "$d" || continue; '
        '  for g in %s; do runuser -u "$u" -- test -d "$d/$g" && echo "HIT|$u|$g"; done; '
        'done; true' % (HOME_ROOT, HOME_ROOT, CONTENT_SUBDIR, " ".join(a))),
    # 700, not the 750 the shell form used: the group bits are added by content-grant-read when
    # access is actually granted, so both transports share nothing until then.
    #
    # AS THE CONTENT ACCOUNT. `install -d -o cu -g cu -m 700` as root follows a symlink at that
    # path, so `~/serverfiles -> /etc/sudoers.d` had root hand that directory to the account —
    # the hole do_content_dir_create closes locally with O_NOFOLLOW. The home is the account's
    # own, so it can make the directory itself, and its chmod through a link reaches only what it
    # could change anyway.
    "content-dir-create": lambda a: (
        "runuser -u {u} -- mkdir -p -m 700 {p} && runuser -u {u} -- chmod 700 {p}".format(
            u=shlex.quote(a[0]), p=shlex.quote(content_path(a[0], CONTENT_SUBDIR)))),
    # Exit status ONLY, because that is the whole of the helper's answer: do_content_game_present
    # and do_content_script_present in tools/panel-helper return 0 or 1 and print nothing.
    #
    # These used to end in `&& echo Y || echo N`, which ALWAYS EXITS 0 — the `|| echo N` succeeds.
    # Both callers ask `rc == 0 or "Y" in out`, so on every REMOTE host (the shell transport) the
    # first clause was unconditionally true and the answer was always "present". content_present()
    # therefore said yes for content that was never downloaded, and
    # _installed_content_lgsm_names() wrote weekly update cron entries for scripts that do not
    # exist. The `or "Y" in out` half was the correct one; the rc clause, added later under a
    # comment reading "The verb's own rc says the same thing", was true of the helper and false
    # here. One rendering, one answer, and the comment is now true of both.
    #
    # Asked AS THE ACCOUNT, as the helper's _probe_rc asks: as root, `test` follows a link the
    # account made, so the answer told it about places only root can see. Exit 2 when the
    # account exists and runuser cannot run as it, which the callers read as "unknown".
    "content-game-present": lambda a: _r13b_probe_as_remote(
        a[0], "test -d %s/." % shlex.quote(content_path(a[0], CONTENT_SUBDIR, a[1]))),
    "content-script-present": lambda a: _r13b_probe_as_remote(
        a[0], "test -x %s" % shlex.quote(content_path(a[0], a[1]))),
    # AS THE CONTENT ACCOUNT (runuser: util-linux, root-only, present wherever useradd is — unlike
    # sudo, which a root-login host may not have). Every path here is inside that account's home,
    # and rm follows a symlink in any component but the last: as root, `~/serverfiles -> /usr/share`
    # or `~/lgsm -> /` from that account turned this into root deleting a directory named after the
    # game (or the script) wherever the link pointed. The helper does this through descriptors
    # that refuse a link (do_content_game_remove); a remote has no helper, so the kernel's own
    # permission check is what this relies on — the account can only delete what it could anyway.
    "content-game-remove": lambda a: " ; ".join(
        "runuser -u %s -- rm -rf %s" % (shlex.quote(a[0]), shlex.quote(p)) for p in
        ([content_path(a[0], CONTENT_SUBDIR, a[1])] if a[2] == "-" else
         [content_path(a[0], CONTENT_SUBDIR, a[1]), content_path(a[0], a[2]),
          content_path(a[0], "lgsm", "config-lgsm", a[2])])),
    # Both names, as the helper removes them (do_content_cron_remove).
    "content-cron-remove": lambda a: "rm -f " + " ".join(shlex.quote(p) for p in dict.fromkeys((
        _r22a_content_cron_path(_username(a[0])), "%s-%s" % (CONTENT_CRON_PREFIX, _username(a[0]))))),
    # The helper's read and its ceiling, with the same rc for a cut read — see the function.
    "f2b-log-lines": _f2b_log_lines_remote,
    # AS THE GAME ACCOUNT, as the helper reads it (do_gmod_mount_read, _as_game_user). Every
    # component of this path is inside that account's home, so as root `ln -s /etc/shadow
    # ~/serverfiles/garrysmod/cfg/mount.cfg` had root print the remote host's password hashes into
    # the panel — and the mount editor writes what it parsed back into that same account's
    # mount.cfg. The helper closed this locally; the remote form was still `cat` as root.
    #
    # And with the helper's rc (do_gmod_mount_read, _emit_mount_cfg): only a mount.cfg that is not
    # there is "no mounts", rc 0. `|| true` made every failed read rc 0 too (EACCES, a directory at
    # the name, runuser refusing or missing), which gmod_current_mounts reads as "mounts nothing",
    # and the remove path then rewrote mount.cfg without every other mount. A failed cat keeps its
    # rc unless the file is absent; the absence test is root's, and a dangling link is not absent.
    "gmod-mount-read": lambda a: _r29a_gmod_mount_read_remote(
        a[0], shlex.quote(home_of(a[0]) + "/" + GMOD_CFG_SUBPATH + "/mount.cfg")),
    "content-grant-read": _content_grant_remote,
    "restart-flags": lambda a: _R18B_RESTART_FLAGS_REMOTE,
    "ufw-delete-num-if": _ufw_delete_num_if_remote,
    "ufw-stored-rules": _fwa_ufw_stored_remote,
    "journal-cron-account": _cron_journal_account_remote,
    "addon-account-prepare": _addon_prepare_remote,
    "addon-account-release": _addon_release_remote,
    "root-crontab-read": lambda a: _ROOT_CRON_READ_REMOTE,
    "nodesource-setup": _nodesource_setup_remote,
    "gamedig-install": _gamedig_install_remote,
}


# ── Game databases (MariaDB / MySQL on the game's own host) ───────────────────────────────────
# Nine verbs create, dump, restore and drop one game server's databases. tools/panel-helper holds
# the same constants, validators and SQL builders (a unit test compares them byte for byte); the
# helper runs them on the panel's own host, and the renderings below run them on a remote.
#
# The database server's ROOT signs in over its unix socket with no password where the server
# allows it ("socket"); otherwise an admin login the operator gave is used over TCP on 127.0.0.1
# ("tcp<port>"). No socket path and no data directory is ever named: the client takes its packaged
# default, which moved between Debian MariaDB releases (/run/mysqld, /run/mariadbd).
#
# SECRETS NEVER REACH A COMMAND LINE. The admin login and a database's password travel on stdin:
#   helper  a small document (db_doc): "admin <user>" then the password on the next line, when the
#           verb signs in with a login; "pw <password>", for the verbs that set or use one; "end".
#   remote  the client option file's three lines ([client], user, password) when the verb signs in
#           with a login, copied into a root-only mktemp file named to the client, then any SQL
#           that carries a password. Every other statement is a fixed text built here from
#           validated names, so it is safe on a command line.
# Whatever the client prints is scrubbed of every secret before anyone reads it: by the helper on
# the panel's host, and by run_privileged (db_scrub) for every transport.
DB_FLAVORS = ("mariadb", "mysql")
# gs<server id>_<slug>: also the user name, so at most 29 characters (MySQL user names hold 32).
# A website's database is ws<site id>_<slug>, the same shape.
DB_NAME_RE = r"[gw]s[1-9][0-9]{0,9}_[a-z0-9]{1,16}"
# A database password (databases.new_password): no quote, backslash or URI delimiter anywhere, so
# it is inert in SQL, option files, YAML, KeyValues, INI and an oxmysql connection URI.
DB_PW_RE = r"[A-Za-z][A-Za-z0-9._-]{23,63}"
# An admin login the operator types: the user's shape, and any printable ASCII password.
DB_ADMIN_USER_RE = r"[A-Za-z0-9_.@-]{1,32}"
DB_ADMIN_PW_RE = r"[\x20-\x7e]{1,128}"
DB_DOC_MAX = 4096
DB_HOSTS = ("localhost", "127.0.0.1")
DB_PANEL_ADMIN = "linuxgsm_panel_admin"
DB_DUMP_DIR = "panel-db-dumps"
DB_ARCHIVE_ROOT = "/var/backups/linuxgsm-panel"
DB_ARCHIVE_DIR = DB_ARCHIVE_ROOT + "/databases"
DB_ARCHIVE_DAYS = 30
DB_IMPORT_MAX = 2 * 1024 * 1024 * 1024
DB_HARDEN_CNF = "/etc/mysql/mariadb.conf.d/60-linuxgsm-panel.cnf"
DB_HARDEN_CNF_TEXT = ("# Written by linuxgsm-panel when it installed this database server.\n"
                      "[mysqld]\nbind-address = 127.0.0.1\nlocal-infile = 0\nskip-name-resolve\n")
# The databases a server the panel may harden can hold besides its own gs<n>_* ones.
DB_SYSTEM_SCHEMAS = ("information_schema", "mysql", "performance_schema", "sys", "test")
# The first line mariadb-dump writes from 10.6.18 / 10.11.8 / 11.x, which older clients and every
# MySQL client refuse. An import drops it; the client's --sandbox (where it has one) does its job.
DB_SANDBOX_LINE = "/*!999999\\- enable the sandbox mode */"
DB_DUMP_OPTS = ("--single-transaction", "--quick", "--routines", "--triggers", "--events",
                "--hex-blob", "--default-character-set=utf8mb4")
DB_DUMP_OPTS_MYSQL = ("--set-gtid-purged=OFF", "--no-tablespaces")
DB_SQL_PROBE = ("SHOW GLOBAL VARIABLES WHERE Variable_name IN ('version','version_comment','port',"
                "'bind_address','skip_networking','socket','local_infile','require_secure_transport',"
                "'partial_revokes');\n"
                "SELECT 'native', PLUGIN_STATUS FROM information_schema.PLUGINS "
                "WHERE PLUGIN_NAME='mysql_native_password';\n"
                "SELECT 'seen', SUBSTRING_INDEX(USER(),'@',-1);\n")
DB_SQL_GRANTS = "SELECT 1;\nSHOW GRANTS;\n"
# The narrow grant for a dedicated panel login, as SHOW GRANTS prints it (MySQL backquotes the
# column names, MariaDB does not): each tuple is what one line must hold. CREATE USER on *.* (make,
# re-key and drop the game accounts), SELECT on mysql.user's User and Host columns only (the check
# that a name is free; no password hash), and every privilege on the gs% databases WITH GRANT OPTION
# (make them, and grant each account its own).
DB_SCOPED_GRANT_MARKS = (("GRANT CREATE USER ON *.* ",),
                         ("GRANT SELECT (", "User", "ON `mysql`.`user` "),
                         ("GRANT ALL PRIVILEGES ON `gs%`.* ", "WITH GRANT OPTION"))
DB_SQL_SHOW = "SHOW DATABASES;\n"
# The packages db-probe asks dpkg about (patterns for the versioned names older releases used).
DB_PROBE_PACKAGES = ("mariadb-server", "mysql-server", "mariadb-server-*", "mysql-server-8*",
                     "percona-server-server")
DB_PORT_DEFAULT = "3306"
# The client's own error numbers for "this login is refused" (1045 access denied, 1698 a socket
# login the server refuses for this account) and "nothing listens on the socket" (2002).
DB_DENIED_ERRORS = ("ERROR 1045", "ERROR 1698")
DB_NO_SERVER_ERRORS = ("ERROR 2002",)
# ...and, for a server on another machine, "nothing answered there" (2002, 2003 TCP, 2013 lost in
# the handshake) and "it takes TLS connections only" (MySQL 3159, MariaDB 4036).
DB_UNREACHABLE_ERRORS = ("ERROR 2002", "ERROR 2003", "ERROR 2013")
DB_TLS_ERRORS = ("ERROR 3159", "ERROR 4036")
# ...and "this password type needs TLS or the server's key" (2061, caching_sha2_password).
DB_KEY_ERRORS = ("ERROR 2061",)
# Which verbs carry a password in the document, and where each verb's auth argument is.
DB_PW_VERBS = frozenset({"db-harden", "db-create", "db-password", "db-import", "db-query"})
DB_AUTH_ARG = {"db-create": 1, "db-password": 1, "db-sizes": 1, "db-dump": 1, "db-drop": 1,
               "db-admin-check": 1, "db-rehost": 1}
# A database server on another machine is reached over Tailscale only (this release): its address,
# and the address each game host's account is made for, are tailnet addresses.
DB_NET_RANGES = ("100.64.0.0/10", "fd7a:115c:a1e0::/48")
# The client's options for such a server: TLS off. Tailscale's WireGuard tunnel already encrypts
# and authenticates every packet between the two machines, and a MariaDB 11.4+ client otherwise
# insists on a verified certificate a stock server does not have. Never for any other address:
# no other kind is accepted. `loose-` makes the client that does not know an option skip it
# (MariaDB's client knows skip-ssl, MySQL's ssl-mode).
DB_NET_TLS_OFF = ("--loose-skip-ssl", "--loose-ssl-mode=DISABLED")
# ...and, over the same tunnel only, the server's RSA public key for a caching_sha2_password login
# (MySQL 8.0+). Without TLS, MySQL's client refuses that login (ERROR 2061) until the server has
# cached the password; asking the server for its key is safe here because WireGuard has already
# authenticated the machine at the other end. MariaDB's client skips the `loose-` option.
DB_NET_KEY = ("--loose-get-server-public-key",)
# A tailnet server that does not answer (a dropped port, a node that is off) is given up on after
# 10 seconds and said as such, well inside the verb's own timeout.
DB_NET_CONNECT = ("--loose-connect-timeout=10",)


def _db_name(s):
    """A game database's name, gs<server id>_<slug>; also the name of its two accounts."""
    if not re.fullmatch(DB_NAME_RE, str(s)):
        raise VerbError("not a game database name")
    return str(s)


def _db_auth(s):
    """How a verb signs in: the socket, a login on 127.0.0.1, or a login on a server on the tailnet.

    `socket` is root over the unix socket, `tcp<port>` an admin login on 127.0.0.1, and
    `tcp<port>@<address>` a login on a server at that tailnet address.
    """
    s = str(s)
    if s == "socket":
        return s
    if not s.startswith("tcp"):
        raise VerbError("not a database sign-in")
    port, _sep, addr = s[3:].partition("@")
    _port(port)
    if _sep:
        db_net_addr(addr)
    return s


def db_net_addr(s):
    """`s` when it is a tailnet address written as Python writes it (no other spelling), else refuse."""
    try:
        a = ipaddress.ip_address(str(s))
    except ValueError:
        raise VerbError("not a tailnet address") from None
    if str(a) != str(s) or not any(a.version == n.version and a in n
                                   for n in (ipaddress.ip_network(r) for r in DB_NET_RANGES)):
        raise VerbError("not a tailnet address")
    return str(s)


def db_net_target(auth):
    """(port, address) of a `tcp<port>[@<address>]` sign-in; the address is 127.0.0.1 without one."""
    port, _sep, addr = auth[3:].partition("@")
    return port, (addr or "127.0.0.1")


def db_conn_net(auth):
    """The client's TCP options for a `tcp...` sign-in: host, port, and TLS off for a tailnet server."""
    port, addr = db_net_target(auth)
    net = list(DB_NET_CONNECT + DB_NET_TLS_OFF + DB_NET_KEY) if "@" in auth else []
    return ["--protocol=tcp", "--host=" + addr, "--port=" + port] + net


def db_drop_extra(s):
    """One of db-drop's optional arguments: the account host (a tailnet address), or `kept`.

    `kept`: the caller already dumped the database into the archive, signed in as its own account
    (a login with fewer rights than root can't read its stored routines), so no second dump is made.
    """
    return "kept" if s == "kept" else db_client_host(s)


def db_drop_opts(extras):
    """(client host or None, kept) from db-drop's optional arguments."""
    hosts = [e for e in extras if e != "kept"]
    return (hosts[0] if hosts else None), "kept" in extras


def db_client_host(s):
    """The one address a game host's account is made for (a tailnet address): never a wildcard."""
    return db_net_addr(s)


def _db_target(s):
    """Where db-import's client connects: `<port>` (127.0.0.1) or `<port>@<tailnet address>`."""
    _db_auth("tcp" + str(s))
    return str(s)


def _db_auth_tcp(s):
    """An admin login's sign-in: `tcp<port>` only (db-admin-check)."""
    s = _db_auth(s)
    if s == "socket":
        raise VerbError("an admin login is checked over TCP")
    return s


def _db_maxconn(s):
    """A per-account connection cap, 1..500."""
    if not re.fullmatch(r"[1-9][0-9]{0,2}", str(s)) or int(s) > 500:
        raise VerbError("not a connection cap in 1..500")
    return str(s)


def _db_account(s):
    """The game account a dump is written as, or "-" when the dump goes to the root-only archive."""
    return "-" if str(s) == "-" else _managed_user(s)


def db_option_value(s):
    r"""`s` as a double-quoted client option-file value.

    The parser (mysys/my_default.c in both servers) strips one pair of surrounding quotes, keeps a
    '#' inside them, and turns \\\\ and \\" back into one character; every backslash is escaped so
    that \\b or \\s in a password stays what was typed.
    """
    return '"%s"' % s.replace("\\", "\\\\").replace('"', '\\"')


def db_defaults_text(user, password):
    """The client option file that signs in as `user`: exactly three lines."""
    return "[client]\nuser=%s\npassword=%s\n" % (db_option_value(user), db_option_value(password))


def db_sql_name(name):
    """`name` when it is a panel database name (DB_NAME_RE), else refuse.

    Every SQL builder below puts names and passwords into statement text (a database name cannot be
    a bound parameter, and the client runs a script), so each checks them here, where the text is
    made, not only where the verb's arguments were read: no caller can get a quote into a statement.
    """
    if not isinstance(name, str) or not re.fullmatch(DB_NAME_RE, name):
        raise VerbError("not a panel database name")
    return name


def db_sql_pw(pw):
    """`pw` when it is a panel-made password (DB_PW_RE: letters, digits, . _ -), else refuse."""
    if not isinstance(pw, str) or not re.fullmatch(DB_PW_RE, pw):
        raise VerbError("not a panel-made password")
    return pw


def db_plugin_check(flavor, plugin):
    """Refuse a password type the server cannot take: MariaDB makes native passwords only."""
    if flavor == "mariadb" and plugin != "native":
        raise VerbError("MariaDB accounts are made with native passwords")


def db_identified(flavor, plugin, pw):
    """The IDENTIFIED clause for a new or changed password.

    MariaDB makes every account with mysql_native_password; its caching_sha2_password plugin is
    not loaded by default. MySQL takes native where the server still offers it (8.0, or 8.4 with
    mysql_native_password=ON) and caching_sha2_password otherwise (plugin_for decides).
    """
    db_plugin_check(flavor, plugin)
    if flavor == "mariadb":
        return "IDENTIFIED VIA mysql_native_password USING PASSWORD('%s')" % db_sql_pw(pw)
    return "IDENTIFIED WITH %s BY '%s'" % (
        "mysql_native_password" if plugin == "native" else "caching_sha2_password", db_sql_pw(pw))


def db_grant_target(name):
    r"""The database-level GRANT target for `name`, its `_` escaped.

    In a database-level GRANT `_` and `%` are wildcards, so `gs12_lp`.* also matched gs12Xlp; the
    escaped form `gs12\_lp`.* is exact whether partial_revokes is on or off.
    """
    return "`%s`.*" % db_sql_name(name).replace("_", "\\_")


def db_hosts(client=None):
    """The hosts a database's accounts are made for: localhost and 127.0.0.1, or one game host's address."""
    return DB_HOSTS if client is None else (db_net_addr(client),)


def db_sql_create(flavor, name, plugin, maxconn, pw, client=None):
    """The statements that make database `name` and its accounts (db_hosts(client))."""
    name, ident = db_sql_name(name), db_identified(flavor, plugin, pw)
    out = ["CREATE DATABASE `%s` CHARACTER SET utf8mb4;" % name]
    out += ["CREATE USER '%s'@'%s' %s WITH MAX_USER_CONNECTIONS %d;" % (name, h, ident, int(maxconn))
            for h in db_hosts(client)]
    out += ["GRANT ALL PRIVILEGES ON %s TO '%s'@'%s';" % (db_grant_target(name), name, h)
            for h in db_hosts(client)]
    return "\n".join(out) + "\n"


def db_sql_password(flavor, name, plugin, pw, client=None):
    """The statements that give `name`'s accounts (db_hosts(client)) a new password."""
    name, ident = db_sql_name(name), db_identified(flavor, plugin, pw)
    return "".join("ALTER USER '%s'@'%s' %s;\n" % (name, h, ident) for h in db_hosts(client))


def db_sql_exists(name):
    """How many of database `name` and accounts called `name` exist already (0: none)."""
    name = db_sql_name(name)
    return ("SELECT (SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME='%s')"
            "+(SELECT COUNT(User) FROM mysql.user WHERE User='%s');\n" % (name, name))


def db_sql_drop(name, client=None):
    """The statements that remove database `name` and its accounts (db_hosts(client)); each may run twice.

    The database first: MySQL 8 refuses DROP USER for the definer of an event or routine (error
    4006) to a login without SET_USER_ID, and once the database is gone the account defines nothing.
    """
    name = db_sql_name(name)
    return ("DROP DATABASE IF EXISTS `%s`;\n" % name
            + "".join("DROP USER IF EXISTS '%s'@'%s';\n" % (name, h) for h in db_hosts(client)))


def db_sql_rehost(name, old, new):
    """The statement that moves `name`'s account from game-host address `old` to `new` (password and grants kept)."""
    name = db_sql_name(name)
    return "RENAME USER '%s'@'%s' TO '%s'@'%s';\n" % (name, db_net_addr(old), name, db_net_addr(new))


def db_sql_tables(name):
    """How many tables database `name` holds."""
    return "SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA='%s';\n" % db_sql_name(name)


def db_sql_sizes(names):
    """One query for the size of every database in `names`: name<TAB>bytes per line."""
    return ("SELECT table_schema, COALESCE(SUM(data_length+index_length),0) FROM information_schema.TABLES "
            "WHERE table_schema IN (%s) GROUP BY table_schema;\n" % ",".join("'%s'" % db_sql_name(n) for n in names))


# ── db-query: statements run as a database's own account (the Databases manager) ─────────────────
# The client only ever reads text this module wrote: each statement's text and each value travel as
# hexadecimal (X'...'), are put in user variables, and run through the server's own PREPARE and
# EXECUTE ... USING, so a value is a bound parameter and no character of a statement or a value can
# reach the client's command parser (`system`, `source`, `\!`...) or end a statement early. PREPARE
# takes ONE statement. The session gets a statement time limit (MariaDB max_statement_time, every
# statement but those in stored procedures; MySQL max_execution_time, read-only SELECTs only, so the
# runner also ends a statement that outlives DB_QUERY_SECONDS with KILL QUERY on its connection),
# short lock waits, and a row cap per statement (sql_select_limit; a LIMIT in the statement wins, so
# the answer is also cut at DB_QUERY_OUT_MAX bytes). Mode `ro` runs everything in a READ ONLY
# transaction that is rolled back.
DB_QUERY_MODES = ("ro", "rw")
DB_QUERY_SECONDS = 30
DB_QUERY_LOCK_WAIT = 10
DB_QUERY_MAX_STATEMENTS = 4
DB_QUERY_SQL_MAX = 65536
DB_QUERY_PARAMS_MAX = 512
DB_QUERY_VALUE_MAX = 65536
DB_QUERY_CAP_MAX = 10000
DB_QUERY_BODY_MAX = 1 << 21
DB_QUERY_OUT_MAX = 2 << 20
# The marks the runner's answer is read by: the connection id first, then one row count per statement.
DB_QUERY_CONN_SQL = "SELECT CONNECTION_ID() AS panel_conn"
DB_QUERY_ROWS_SQL = "SELECT ROW_COUNT() AS panel_rows"
# The client's options besides the connection's: no client command but DELIMITER and \C in what it
# reads (--binary-mode, both clients), no LOAD DATA LOCAL, and the sandbox / system-command refusals
# where the client has them; XML answers (NULL told from the text NULL), rows streamed, each answer
# written out at once.
DB_QUERY_OPTS = ("--binary-mode", "--loose-local-infile=0", "--loose-sandbox", "--loose-system-command=OFF", "--batch",
                 "--xml", "--quick", "--unbuffered", "--default-character-set=utf8mb4")


def _db_query_text(v, limit, what):
    """`v` when it is a str of at most `limit` UTF-8 bytes, else refuse."""
    if not isinstance(v, str) or len(v.encode("utf-8", "surrogatepass")) > limit:
        raise VerbError("%s is not text of at most %d bytes" % (what, limit))
    try:
        v.encode("utf-8")
    except UnicodeEncodeError:
        raise VerbError("%s is not UTF-8 text" % what) from None
    return v


def db_query_statements(run):
    """The statements of a db-query, validated: [(sql, params, cap)].

    1..DB_QUERY_MAX_STATEMENTS of {"sql": text, "params": [None | text, ...], "cap": rows (0: none)}.
    """
    if not isinstance(run, list) or not 1 <= len(run) <= DB_QUERY_MAX_STATEMENTS:
        raise VerbError("not a list of statements")
    return [_db_query_item(item) for item in run]


def _db_query_item(item):
    """One statement of a db-query, validated: (sql, params, cap)."""
    if not isinstance(item, dict) or set(item) - {"sql", "params", "cap"}:
        raise VerbError("not a statement")
    sql = _db_query_text(item.get("sql"), DB_QUERY_SQL_MAX, "a statement")
    params = item.get("params") or []
    if not sql.strip() or not isinstance(params, list) or len(params) > DB_QUERY_PARAMS_MAX:
        raise VerbError("not a statement")
    return sql, [None if p is None else _db_query_text(p, DB_QUERY_VALUE_MAX, "a value") for p in params], \
        _db_query_cap(item.get("cap") or 0)


def _db_query_cap(cap):
    """A statement's row cap, 0 (none) to DB_QUERY_CAP_MAX."""
    if isinstance(cap, bool) or not isinstance(cap, int) or not 0 <= cap <= DB_QUERY_CAP_MAX:
        raise VerbError("not a row cap")
    return cap


def db_query_hex(text):
    """`text` as a hexadecimal literal of its UTF-8 bytes (X'...'): only 0-9 and A-F inside the quotes."""
    return "X'%s'" % text.encode("utf-8").hex().upper()


def _db_query_limits(flavor):
    """The session's statement time limit and lock waits, in the server's own words."""
    # MySQL also reads information_schema's row counts and sizes fresh (they are cached a day by default).
    limit = (["SET SESSION max_statement_time=%d;" % DB_QUERY_SECONDS] if flavor == "mariadb"
             else ["SET SESSION max_execution_time=%d;" % (DB_QUERY_SECONDS * 1000),
                   "SET SESSION information_schema_stats_expiry=0;"])
    return limit + ["SET SESSION innodb_lock_wait_timeout=%d;" % DB_QUERY_LOCK_WAIT,
                    "SET SESSION lock_wait_timeout=%d;" % DB_QUERY_LOCK_WAIT]


def _db_query_one(sql, params, cap):
    """The lines that run one statement: PREPARE from hex, the values bound, the row count after it."""
    out = ["SET @panel_q = CONVERT(%s USING utf8mb4);" % db_query_hex(sql), "PREPARE panel_s FROM @panel_q;"]
    names = ["@panel_p%d" % i for i in range(len(params))]
    if params:
        out.append("SET " + ", ".join("%s = %s" % (n, "NULL" if p is None else db_query_hex(p))
                                      for n, p in zip(names, params)) + ";")
    if cap:
        out.append("SET SESSION sql_select_limit = %d;" % cap)
    out.append("EXECUTE panel_s" + (" USING " + ", ".join(names) if names else "") + ";")
    out.append(DB_QUERY_ROWS_SQL + ";")
    if cap:
        out.append("SET SESSION sql_select_limit = DEFAULT;")
    out.append("DEALLOCATE PREPARE panel_s;")
    return out


def db_query_script(flavor, mode, run):
    """What the client reads for a db-query: limits, the connection id, then each statement."""
    if flavor not in DB_FLAVORS or mode not in DB_QUERY_MODES:
        raise VerbError("not a query mode")
    lines = _db_query_limits(flavor) + [DB_QUERY_CONN_SQL + ";"]
    if mode == "ro":
        lines.append("START TRANSACTION READ ONLY;")
    for sql, params, cap in db_query_statements(run):
        lines += _db_query_one(sql, params, cap)
    if mode == "ro":
        lines.append("ROLLBACK;")
    return "\n".join(lines) + "\n"


def db_query_body(run):
    """The JSON a db-query's helper document carries after its "end" line."""
    return json.dumps({"run": [{"sql": s, "params": p, "cap": c} for s, p, c in db_query_statements(run)]},
                      separators=(",", ":"))


def db_sql_harden(pw):
    """What mariadb-secure-installation does, without its root-password step, plus the panel's admin.

    Root keeps signing in over the unix socket, so it never gets a password. Every statement may
    run again: an admin that exists already only gets the new password.
    """
    a = "'%s'@'localhost'" % DB_PANEL_ADMIN
    ident = db_identified("mariadb", "native", pw)
    return ("DELETE FROM mysql.global_priv WHERE User='';\n"
            "DELETE FROM mysql.global_priv WHERE User='root' AND Host NOT IN ('localhost','127.0.0.1','::1');\n"
            "DROP DATABASE IF EXISTS test;\n"
            "DELETE FROM mysql.db WHERE Db='test' OR Db='test\\\\_%';\n"
            "FLUSH PRIVILEGES;\n"
            "CREATE USER IF NOT EXISTS " + a + " " + ident + ";\n"
            "ALTER USER " + a + " " + ident + ";\n"
            "GRANT ALL PRIVILEGES ON *.* TO " + a + " WITH GRANT OPTION;\n"
            "FLUSH PRIVILEGES;\n")


def db_foreign(listing):
    """The databases in a SHOW DATABASES listing the panel did not make (or the system's own)."""
    return [d for d in listing.splitlines() if d.strip() and d not in DB_SYSTEM_SCHEMAS
            and not re.fullmatch(DB_NAME_RE, d)]


def db_grants_verdict(text):
    """'ok', 'scoped' or 'lacks_grants' for a login's SHOW GRANTS `text`.

    'ok': every privilege on *.* WITH GRANT OPTION on one line (ALL PRIVILEGES, or a list holding
    CREATE USER: MySQL 8 spells root's grant out privilege by privilege). 'scoped': the narrow grant
    the Databases tab offers for a dedicated panel login (DB_SCOPED_GRANT_MARKS), every part of it.
    Each line is read on its own: MySQL prints its dynamic privileges on a line of their own.
    """
    lines = text.splitlines()
    for line in lines:
        if (" ON *.* " in line and "WITH GRANT OPTION" in line
                and ("ALL PRIVILEGES" in line or "CREATE USER" in line)):
            return "ok"
    if all(any(all(m in line for m in marks) for line in lines) for marks in DB_SCOPED_GRANT_MARKS):
        return "scoped"
    return "lacks_grants"


def db_error_kind(text):
    """'denied', 'nosocket' or 'error' for a client that failed with `text`."""
    if any(e in text for e in DB_DENIED_ERRORS):
        return "denied"
    if any(e in text for e in DB_NO_SERVER_ERRORS):
        return "nosocket"
    return "error"


def db_failed_word(text):
    """'unreachable', 'tls', 'keyauth' or 'unreadable' for a sign-in that failed with `text` (not refused)."""
    if any(e in text for e in DB_UNREACHABLE_ERRORS):
        return "unreachable"
    if any(e in text for e in DB_KEY_ERRORS):
        return "keyauth"
    return "tls" if any(e in text for e in DB_TLS_ERRORS) else "unreadable"


def db_scrub(text, secrets):
    """`text` with every secret in `secrets`, as typed or as an option file holds it, replaced by ***."""
    for s in secrets:
        if s:
            text = text.replace(s, "***").replace(db_option_value(s)[1:-1], "***")
    return text


def _db_secret_values(secrets):
    """The passwords in a run_privileged `secrets` mapping, for db_scrub."""
    secrets = secrets or {}
    admin = secrets.get("admin") or ("", "")
    return [v for v in (admin[1], secrets.get("pw")) if v]


def _db_checked_secrets(verb, checked, secrets):
    """(admin (user, password) or None, pw or None), validated for this verb and its auth."""
    secrets = secrets or {}
    admin, pw = secrets.get("admin"), secrets.get("pw")
    wants_admin = verb in DB_AUTH_ARG and checked[DB_AUTH_ARG[verb]].startswith("tcp")
    if wants_admin:
        if not admin or not re.fullmatch(DB_ADMIN_USER_RE, str(admin[0])) \
                or not re.fullmatch(DB_ADMIN_PW_RE, str(admin[1])):
            raise VerbError("this sign-in needs a valid admin login")
        admin = (str(admin[0]), str(admin[1]))
    else:
        admin = None
    if verb in DB_PW_VERBS:
        if not pw or not re.fullmatch(DB_PW_RE, str(pw)):
            raise VerbError("not a database password")
        pw = str(pw)
    else:
        pw = None
    return admin, pw


def db_doc(verb, args, secrets=None):
    """The helper's stdin for a database verb: the admin login and password it needs, then 'end'."""
    admin, pw = _db_checked_secrets(verb, check_args(verb, args), secrets)
    out = ""
    if admin:
        out += "admin %s\n%s\n" % admin
    if pw:
        out += "pw %s\n" % pw
    out += "end\n"
    if verb == "db-query":
        out += db_query_body((secrets or {}).get("query"))
    return out


def _db_client(a, at):
    """The optional client-host argument at index `at`: one game host's address, or None (this host)."""
    return a[at] if len(a) > at else None


def _db_remote_sql(verb, a, pw):
    """The SQL a remote rendering reads on stdin: only the statements that carry a password."""
    if verb == "db-create":
        return db_sql_create(a[0], a[2], a[3], a[4], pw, _db_client(a, 5))
    if verb == "db-password":
        return db_sql_password(a[0], a[2], a[3], pw, _db_client(a, 4))
    if verb == "db-harden":
        return db_sql_harden(pw)
    return ""


def db_remote_stdin(verb, args, secrets=None):
    """A remote rendering's stdin: the option-file lines it signs in with, then any secret SQL."""
    a = check_args(verb, args)
    admin, pw = _db_checked_secrets(verb, a, secrets)
    if verb == "db-import":
        return db_defaults_text(a[3], pw)
    if verb == "db-query":
        return db_defaults_text(a[2], pw) + db_query_script(a[0], a[3], (secrets or {}).get("query"))
    head = db_defaults_text(*admin) if admin else ""
    return head + _db_remote_sql(verb, a, pw)


# ── the remote renderings (and the panel's own host before the helper is installed) ──
# Each is one bash script run as root. stderr is folded into stdout, as the helper's merged
# answer is, and run_privileged scrubs both. The client and dump tool are found by name, as
# root's PATH has them: MariaDB 11 ships mysql/mysqldump only in mariadb-client-compat.
def _db_client_sh(flavor, dump=False):
    """Shell that sets C (the client) or D (the dump tool) for `flavor`, or ends saying none is there."""
    if dump:
        names = "mariadb-dump || command -v mysqldump" if flavor == "mariadb" else "mysqldump"
        return 'D=$(command -v %s) || { echo "panel-db: no dump tool"; exit 127; }; ' % names
    names = "mariadb || command -v mysql" if flavor == "mariadb" else "mysql"
    return 'C=$(command -v %s) || { echo "panel-db: no database client"; exit 127; }; ' % names


def _db_conn_sh(auth):
    """Shell that reads the sign-in from stdin (a login) and sets CONN to the connection options."""
    if auth == "socket":
        return "CONN=(--protocol=socket --user=root); "
    return ('f=$(mktemp) || exit 1; '
            '{ IFS= read -r l1 && IFS= read -r l2 && IFS= read -r l3 '
            '&& printf "%%s\\n" "$l1" "$l2" "$l3"; } > "$f" || exit 2; '
            'CONN=(--defaults-extra-file="$f" %s); ' % shlex.join(db_conn_net(auth)))


def _db_prelude(flavor, auth, dump=False):
    """The opening every database rendering shares: streams, umask, client, sign-in and cl()."""
    return ("exec 2>&1; set -o pipefail; umask 077; f=; trap '[ -n \"$f\" ] && rm -f -- \"$f\"' EXIT; "
            + _db_client_sh(flavor) + (_db_client_sh(flavor, dump=True) if dump else "")
            + _db_conn_sh(auth)
            # --defaults-extra-file must be the first option, so CONN comes straight after the tool.
            + 'cl() { "$C" "${CONN[@]}" --batch --skip-column-names "$@"; }; ')


def _db_dump_opts(flavor):
    return " ".join(DB_DUMP_OPTS + (DB_DUMP_OPTS_MYSQL if flavor == "mysql" else ()))


def _db_dd_sh(flavor):
    """Shell defining dump1 NAME: the dump of one database on stdout."""
    return 'dump1() { "$D" "${CONN[@]}" %s "$1"; }; ' % _db_dump_opts(flavor)


# Removes the archive's dumps past their days: a game server's (gs…) and a website's (ws…).
_DB_PRUNE_SH = "find \"$A\" -maxdepth 1 -type f -name '[gw]s*_*-*.sql.gz' -mtime +%d -delete" % DB_ARCHIVE_DAYS


def _db_archive_sh(names):
    """Shell that dumps each of `names` into the root-only archive; rc 1 if any dump failed."""
    return ("A=%s; mkdir -p -m 700 %s \"$A\" && chmod 700 \"$A\" && [ ! -L \"$A\" ] || exit 1; "
            "t=$(date -u +%%Y%%m%%dT%%H%%M%%SZ); rc=0; "
            "for n in %s; do o=\"$A/$n-$t.sql.gz\"; "
            "if dump1 \"$n\" | gzip > \"$o.tmp\" && mv -f \"$o.tmp\" \"$o\"; then echo \"dumped=$n\"; "
            "else rm -f \"$o.tmp\"; echo \"failed=$n\"; rc=1; fi; done; "
            % (shlex.quote(DB_ARCHIVE_DIR), shlex.quote(DB_ARCHIVE_ROOT), " ".join(names)) + _DB_PRUNE_SH + "; ")


# Run AS THE GAME ACCOUNT: makes ~/panel-db-dumps and writes one dump's .tmp from stdin. A link
# planted at either name is followed as that account, so it can reach only what the account can.
_DB_GAME_WRITE_SH = ('umask 077; d="$1/%s"; mkdir -p "$d" && [ ! -L "$d" ] '
                     '&& rm -f -- "$d/$2.sql.gz.tmp" && set -C && cat > "$d/$2.sql.gz.tmp"' % DB_DUMP_DIR)


def _db_game_dump_sh(account, names):
    """Shell that dumps each of `names` into the account's ~/panel-db-dumps, written as the account."""
    u, h = shlex.quote(account), shlex.quote(home_of(account))
    p = '"$H/%s/$n.sql.gz' % DB_DUMP_DIR
    return ("H=%s; rc=0; for n in %s; do "
            "if dump1 \"$n\" | gzip | runuser -u %s -- bash -c %s _ \"$H\" \"$n\"; then "
            "if runuser -u %s -- mv -f %s.tmp\" %s\"; then echo \"dumped=$n\"; "
            "else echo \"failed=$n\"; rc=1; fi; "
            "else runuser -u %s -- rm -f %s.tmp\"; echo \"failed=$n\"; rc=1; fi; done; "
            % (h, " ".join(names), u, shlex.quote(_DB_GAME_WRITE_SH), u, p, p, u, p))


def _db_dump_remote(a):
    """db-dump: flavor auth dest account name..."""
    flavor, auth, dest, account, names = a[0], a[1], a[2], a[3], a[4:]
    if dest == "game" and account == "-":
        raise VerbError("a dump into a server's files needs its account")
    body = _db_archive_sh(names) if dest == "archive" else _db_game_dump_sh(account, names)
    return _db_prelude(flavor, auth, dump=True) + _db_dd_sh(flavor) + body + "exit $rc"


def _db_drop_remote(a):
    """db-drop: flavor auth name [client] [kept]. Keep an archive copy, or drop only an empty database.

    `kept`: the copy was made already, by the database's own account; none is made here.
    """
    flavor, auth, name = a[:3]
    client, copied = db_drop_opts(a[3:])
    drop = "cl -e %s </dev/null && echo dropped" % shlex.quote(db_sql_drop(name, client))
    if copied:
        return _db_prelude(flavor, auth) + drop
    return (_db_prelude(flavor, auth, dump=True) + _db_dd_sh(flavor) + _db_archive_sh([name])
            + 'k=; if [ "$rc" != 0 ]; then t=$(cl -e %s </dev/null) || exit 1; '
            '[ "$t" = 0 ] || { echo "panel-db: no copy could be kept and the database is not empty"; exit 3; }; '
            "k=nocopy; fi; %s $k" % (shlex.quote(db_sql_tables(name)), drop))


def _db_create_remote(a):
    """db-create: flavor auth name plugin maxconn. Never adopts; cleans up after itself."""
    db_plugin_check(a[0], a[3])          # refuse MariaDB + sha2 before anything runs
    return (_db_prelude(a[0], a[1])
            + "x=$(cl -e %s </dev/null) || exit 1; "
            '[ "$x" = 0 ] || { echo "panel-db: that database or account already exists"; exit 3; }; '
            "if cl; then echo created; else rc=$?; cl -e %s </dev/null; exit $rc; fi"
            % (shlex.quote(db_sql_exists(a[2])), shlex.quote(db_sql_drop(a[2], _db_client(a, 5)))))


def _db_password_remote(a):
    """db-password: flavor auth name plugin. The ALTER USER statements arrive on stdin."""
    db_plugin_check(a[0], a[3])
    return _db_prelude(a[0], a[1]) + "cl && echo changed"


def _db_rehost_remote(a):
    """db-rehost: flavor auth name old new. RENAME USER keeps the account's password and grants."""
    return _db_prelude(a[0], a[1]) + "cl -e %s </dev/null && echo moved" % shlex.quote(db_sql_rehost(a[2], a[3], a[4]))


def _db_dump_times_sh(account, names):
    """Shell printing dump=<name><TAB><mtime> for each of `names` with a dump in the account's files."""
    if account == "-":
        return ""
    d = shlex.quote(home_of(account) + "/" + DB_DUMP_DIR)
    return ("d=%s; if [ -d \"$d\" ] && [ ! -L \"$d\" ]; then for n in %s; do z=\"$d/$n.sql.gz\"; "
            "if [ -f \"$z\" ] && [ ! -L \"$z\" ]; then printf 'dump=%%s\\t%%s\\n' \"$n\" \"$(stat -c %%Y -- \"$z\")\"; fi; "
            "done; fi; " % (d, " ".join(names)))


def _db_sizes_remote(a):
    """db-sizes: flavor auth account name... The sizes, then which databases have a dump in the files."""
    return (_db_prelude(a[0], a[1]) + "cl -e %s </dev/null || exit $?; " % shlex.quote(db_sql_sizes(a[3:]))
            + _db_dump_times_sh(a[2], a[3:]) + "exit 0")


def _db_admin_check_remote(a):
    """db-admin-check: flavor tcp<port>[@address]. Answers ok / scoped / denied / lacks_grants, or fails.

    A failure says unreachable (nothing answered), tls (TLS connections only) or unreadable.
    """
    fails = ('case "$o" in *"%s"*|*"%s"*) echo denied; exit 0;; ' % DB_DENIED_ERRORS
             + '*"%s"*|*"%s"*|*"%s"*) echo unreachable; exit 1;; ' % DB_UNREACHABLE_ERRORS
             + '*"%s"*) echo keyauth; exit 1;; ' % DB_KEY_ERRORS
             + '*"%s"*|*"%s"*) echo tls; exit 1;; esac; echo unreadable; exit 1' % DB_TLS_ERRORS)
    return (_db_prelude(a[0], a[1])
            + "o=$(cl -e %s </dev/null 2>&1); rc=$?; " % shlex.quote(DB_SQL_GRANTS)
            + 'if [ "$rc" != 0 ]; then %s; fi; ' % fails
            + "if printf '%%s\\n' \"$o\" | grep -F ' ON *.* ' | grep -F 'WITH GRANT OPTION' "
            "| grep -qE 'ALL PRIVILEGES|CREATE USER'; then echo ok; elif %s; then echo scoped; "
            "else echo lacks_grants; fi; " % _db_scoped_sh()
            # Signed in already: what the server is (version, port, native logins), as db-probe reads it.
            + "cl -e %s </dev/null 2>/dev/null | awk -F'\\t' 'NF==2 {print \"var.\" $1 \"=\" $2}'; exit 0"
            % shlex.quote(DB_SQL_PROBE))


def _db_scoped_sh():
    """Shell that succeeds when "$o" (SHOW GRANTS) holds every line DB_SCOPED_GRANT_MARKS describes."""
    return " && ".join("printf '%s\\n' \"$o\" | " + " | ".join(
        ("grep -qF " if i == len(marks) - 1 else "grep -F ") + shlex.quote(m) for i, m in enumerate(marks))
        for marks in DB_SCOPED_GRANT_MARKS)


def _db_harden_remote(a):
    """db-harden: mariadb. Refuses a server holding databases the panel did not make."""
    if a[0] != "mariadb":
        raise VerbError("only a MariaDB server the panel installed is hardened")
    keep = "|".join(DB_SYSTEM_SCHEMAS) + "|" + DB_NAME_RE
    cnf, tmp = shlex.quote(DB_HARDEN_CNF), shlex.quote(DB_HARDEN_CNF + ".tmp")
    return (_db_prelude("mariadb", "socket")
            + "x=$(cl -e %s </dev/null) || exit 1; "
            "bad=$(printf '%%s\\n' \"$x\" | grep -Ev %s | grep -v '^$'); "
            '[ -z "$bad" ] || { echo "panel-db: the server holds databases the panel did not make"; exit 3; }; '
            "mkdir -p %s && printf '%%s' %s > %s && chmod 644 %s && mv -f %s %s || exit 1; "
            "systemctl restart mariadb || exit 1; cl && echo hardened"
            % (shlex.quote(DB_SQL_SHOW), shlex.quote("^(%s)$" % keep),
               shlex.quote(os.path.dirname(DB_HARDEN_CNF)), shlex.quote(DB_HARDEN_CNF_TEXT),
               tmp, tmp, tmp, cnf))


# Run AS THE GAME ACCOUNT by db-import: $1 home, $2 database, $3 port, $4 client. Reads the
# database's own sign-in from stdin into the account's own mktemp file.
_DB_IMPORT_SH = (
    'set -o pipefail; umask 077; f=$(mktemp) || exit 1; trap \'rm -f -- "$f"\' EXIT; '
    '{ IFS= read -r l1 && IFS= read -r l2 && IFS= read -r l3 && printf "%%s\\n" "$l1" "$l2" "$l3"; } '
    '> "$f" || exit 2; d="$1/%s"; z="$d/$2.sql.gz"; '
    # The folder as well as the file: the helper opens both O_NOFOLLOW, and db-sizes reads a linked folder
    # as no dump, so a ~/panel-db-dumps linked elsewhere is no dump here too.
    '[ ! -L "$d" ] && [ -f "$z" ] && [ ! -L "$z" ] || { echo "panel-db: no dump of that database in the server\'s files"; exit 4; }; '
    '[ "$(stat -c %%s -- "$z")" -le %d ] || { echo "panel-db: the dump is larger than 2 GiB"; exit 4; }; '
    'sb=; case "$("$4" --help 2>/dev/null)" in *--sandbox*) sb=--sandbox;; esac; '
    "gzip -dc -- \"$z\" | sed %s | \"$4\" --defaults-extra-file=\"$f\" $sb --protocol=tcp "
    '--host="$5" --port="$3" "${@:6}" --binary-mode --loose-local-infile=0 --batch "$2" && echo restored'
    % (DB_DUMP_DIR, DB_IMPORT_MAX,
       shlex.quote("1{\\%^" + re.sub(r"([*\\])", r"\\\1", DB_SANDBOX_LINE) + "$%d;}")))


def _db_import_remote(a):
    """db-import: flavor port[@address] account name. Runs the client as the account, as the database's user."""
    flavor, target, account, name = a
    port, addr = db_net_target("tcp" + target)
    # Every tailnet option db_conn_net gives the other connections (and the helper's own db-import):
    # without the key option a MySQL 8 caching_sha2 login over the tunnel fails with ERROR 2061
    # whenever the server has not cached the password, and a server that is off would hold the
    # restore to the verb's own timeout instead of 10 seconds.
    tls = " ".join(DB_NET_CONNECT + DB_NET_TLS_OFF + DB_NET_KEY) if "@" in target else ""
    return ("exec 2>&1; " + _db_client_sh(flavor)
            + "runuser -u %s -- bash -c %s _ %s %s %s \"$C\" %s %s"
            % (shlex.quote(account), shlex.quote(_DB_IMPORT_SH), shlex.quote(home_of(account)), name, port,
               addr, tls)).rstrip()


def _db_query_remote(a):
    """db-query: flavor port[@address] name mode. Run as the database's own account (DB_QUERY_*).

    The sign-in's three option-file lines come first on stdin, then the statements (db_query_script).
    The answer is cut at DB_QUERY_OUT_MAX bytes; a run that outlives DB_QUERY_SECONDS (+5) is killed,
    and the statement it left running on the server is ended with KILL QUERY on its connection.
    A killed run is rc 137 from GNU timeout and 124 from uutils' (Ubuntu 26.04's coreutils), so both count.
    """
    flavor, target, _name, _mode = a
    conn = shlex.join(db_conn_net("tcp" + target))
    opts = shlex.join(list(DB_QUERY_OPTS) + [a[2]])
    return ("set -o pipefail; umask 077; f=; o=; trap 'rm -f -- \"$f\" \"$o\"' EXIT; " + _db_client_sh(flavor)
            + 'f=$(mktemp) && o=$(mktemp) || exit 1; '
            '{ IFS= read -r l1 && IFS= read -r l2 && IFS= read -r l3 && printf "%%s\\n" "$l1" "$l2" "$l3"; } '
            '> "$f" || exit 2; '
            'timeout -s KILL %d "$C" --defaults-file="$f" %s %s 2>&1 | head -c %d > "$o"; rc=${PIPESTATUS[0]}; '
            'cat -- "$o"; if [ "$(stat -c %%s -- "$o")" -ge %d ]; then echo; echo "panel-db: output cut"; exit 0; fi; '
            'if [ "$rc" = 137 ] || [ "$rc" = 124 ]; then id=$(grep -o -m1 \'<field name="panel_conn">[0-9]*<\' "$o" | tr -dc 0-9); '
            '[ -n "$id" ] && timeout 15 "$C" --defaults-file="$f" %s --batch -e "KILL QUERY $id" </dev/null >/dev/null 2>&1; '
            'echo "panel-db: timed out"; exit 124; fi; exit "$rc"'
            % (DB_QUERY_SECONDS + 5, conn, opts, DB_QUERY_OUT_MAX, DB_QUERY_OUT_MAX, conn))


def _db_probe_remote(_a):
    """db-probe: which server is here, and whether root signs in over the socket. Writes nothing."""
    pk = " ".join(shlex.quote(p) for p in DB_PROBE_PACKAGES)
    return ("exec 2>&1; dpkg-query -W -f='${Package}\\t${db:Status-Abbrev}\\t${Version}\\n' %s 2>/dev/null "
            "| awk -F'\\t' '$2 ~ /^ii/ {print \"pkg=\" $1 \"\\t\" $3}'; "
            "for u in mariadb mysql; do echo \"active.$u=$(systemctl is-active \"$u\" 2>/dev/null)\"; done; "
            "ss -Hltn 'sport = :%s' 2>/dev/null | awk '{print \"listen=\" $4}'; "
            "C=$(command -v mariadb || command -v mysql) || { echo socket_root=noclient; exit 0; }; "
            "o=$(\"$C\" --protocol=socket --user=root --batch --skip-column-names -e %s </dev/null 2>&1); "
            'if [ $? = 0 ]; then echo socket_root=ok; '
            "printf '%%s\\n' \"$o\" | awk -F'\\t' 'NF==2 {print \"var.\" $1 \"=\" $2}'; "
            'else case "$o" in *"%s"*|*"%s"*) echo socket_root=denied;; *"%s"*) echo socket_root=nosocket;; '
            "*) echo socket_root=error;; esac; fi; exit 0"
            % ((pk, DB_PORT_DEFAULT, shlex.quote(DB_SQL_PROBE)) + DB_DENIED_ERRORS + DB_NO_SERVER_ERRORS))


_ARGV.update({
    "db-probe": ([], lambda a: [], None),
    "db-harden": ([_choice(*DB_FLAVORS)], lambda a: [], None),
    "db-create": ([_choice(*DB_FLAVORS), _db_auth, _db_name, _choice("native", "sha2"), _db_maxconn,
                   Rest(db_client_host, minimum=0, maximum=1)],
                  lambda a: [], None),
    "db-password": ([_choice(*DB_FLAVORS), _db_auth, _db_name, _choice("native", "sha2"),
                     Rest(db_client_host, minimum=0, maximum=1)], lambda a: [], None),
    "db-sizes": ([_choice(*DB_FLAVORS), _db_auth, _db_account, Rest(_db_name, maximum=64)], lambda a: [], None),
    "db-dump": ([_choice(*DB_FLAVORS), _db_auth, _choice("game", "archive"), _db_account,
                 Rest(_db_name, maximum=64)], lambda a: [], None),
    "db-import": ([_choice(*DB_FLAVORS), _db_target, _managed_user, _db_name], lambda a: [], None),
    "db-drop": ([_choice(*DB_FLAVORS), _db_auth, _db_name, Rest(db_drop_extra, minimum=0, maximum=2)],
                lambda a: [], None),
    "db-admin-check": ([_choice(*DB_FLAVORS), _db_auth_tcp], lambda a: [], None),
    "db-rehost": ([_choice(*DB_FLAVORS), _db_auth, _db_name, db_client_host, db_client_host],
                  lambda a: [], None),
    "db-query": ([_choice(*DB_FLAVORS), _db_target, _db_name, _choice(*DB_QUERY_MODES)], lambda a: [], None),
})
_REMOTE_ACTIONS.update({
    "db-probe": _db_probe_remote,
    "db-harden": _db_harden_remote,
    "db-create": _db_create_remote,
    "db-password": _db_password_remote,
    "db-sizes": _db_sizes_remote,
    "db-dump": _db_dump_remote,
    "db-import": _db_import_remote,
    "db-drop": _db_drop_remote,
    "db-admin-check": _db_admin_check_remote,
    "db-rehost": _db_rehost_remote,
    "db-query": _db_query_remote,
    # The helper's do_database_archive_prune in shell: it never makes the archive.
    "database-archive-prune": lambda a: ("A=%s; [ -d \"$A\" ] && [ ! -L \"$A\" ] || exit 0; %s" % (shlex.quote(DB_ARCHIVE_DIR), _DB_PRUNE_SH)),
})
DB_VERBS = frozenset(v for v in _ARGV if v.startswith("db-"))
# The website verbs (privileged_websites): the helper's own. No shell form renders them, so they are local-only for
# remote_command; a managed host runs them through its own copy of the helper (ssh_manager/websites_host.py), with
# the three commands privileged_websites renders for it (remote_verb_command: a website verb through that helper,
# validated by this table; remote_probe_sh: the host check; remote_place_sh: the placing of the helper).
LOCAL_ONLY_VERBS = LOCAL_ONLY_VERBS | _pws.install(_ARGV, VerbError, _choice)




def check_args(verb, args):
    """Validated arguments for `verb`, as strings. Raises VerbError on anything unexpected."""
    spec = _ARGV.get(verb)
    if spec is None:
        raise VerbError("unknown verb")
    validators = spec[0]
    args = list(args)
    checks = _arg_checks(verb, validators, len(args))
    out = [check(v) for v, check in zip(args, checks)]
    # The one verb where an argument constrains another: a directive may only be set to a value
    # from its own allowed set, so the PAIR is checked, not just each half.
    if verb == "sshd-set-directive" and out[1] not in SSHD_DIRECTIVES[out[0]]:
        raise VerbError("%s may not be set to that value" % out[0])
    return out


def _arg_checks(verb, validators, count):
    """One validator per argument for `count` arguments to `verb`; VerbError on a wrong count.

    A trailing Rest validator consumes every remaining argument, between its minimum and maximum.
    """
    rest = validators[-1] if validators and isinstance(validators[-1], Rest) else None
    fixed = validators[:-1] if rest else validators
    if rest is None:
        if count != len(fixed):
            raise VerbError("%s takes %d argument(s), got %d" % (verb, len(fixed), count))
        return list(fixed)
    low, high = len(fixed) + rest.minimum, len(fixed) + rest.maximum
    if not low <= count <= high:
        raise VerbError("%s takes %d..%d argument(s), got %d" % (verb, low, high, count))
    return list(fixed) + [rest.check] * (count - len(fixed))


def tool_argv(verb, args):
    """The real tool's argument vector for `verb` — e.g. ['/usr/sbin/ufw', 'status', 'numbered']."""
    return _ARGV[verb][1](check_args(verb, args))


# Verbs with a SECRET argument: {verb: (its index, the text the TOOL reads on stdin)}.
#
# The Ubuntu Pro token and the Tailscale auth key were argv elements: `sudo -n panel-helper
# pro-attach <token>` then `pro attach <token>` on the panel host, and `sudo bash -c 'pro attach
# <token>'` / `tailscale up --auth-key <key>` on a remote. /proc/<pid>/cmdline is world-readable
# unless /proc is mounted hidepid, so any local account — a game-server user included — could read
# a subscription token or a reusable tailnet key for as long as the command ran (up to 240s).
#
# The secret is now validated like any argument, and then travels on STDIN only: to the helper,
# which validates it again and hands it to the tool on the tool's stdin (`pro attach
# --attach-config -`, `tailscale up --auth-key file:/dev/stdin`); and over SSH, where the remote
# rendering copies stdin into a root-only mktemp file and names that file instead (see
# _SECRET_REMOTE). The token doc is a double-quoted YAML string, which the token's charset keeps
# inert and which keeps an all-digit token a string.
SECRET_STDIN = {
    "pro-attach": (0, lambda secret: 'token: "%s"\n' % secret),
    "tailscale-up-key": (0, lambda secret: secret + "\n"),
}


def stdin_for(verb, args=None):
    """Text to feed the TOOL on stdin, or None.

    `ufw delete <n>` prompts; answering it here is what replaces the old `yes | ufw delete n`, and
    with it the pipe and the shell. For a SECRET_STDIN verb it is the secret, in the form that tool
    reads — which is why the arguments are needed.
    """
    if verb in SECRET_STDIN and args is not None:
        index, doc = SECRET_STDIN[verb]
        return doc(check_args(verb, args)[index])
    return _ARGV[verb][2]


def helper_stdin(verb, args, secrets=None):
    """Text for the HELPER's stdin.

    The bare secret for a SECRET_STDIN verb (the helper checks it and formats it for the tool
    itself), a database verb's document (db_doc, with `secrets`), else what stdin_for gives.
    """
    if verb in DB_VERBS:
        return db_doc(verb, args, secrets)
    if verb in SECRET_STDIN:
        return check_args(verb, args)[SECRET_STDIN[verb][0]] + "\n"
    return stdin_for(verb)


def remote_stdin(verb, args, secrets=None):
    """Text for the remote command's stdin, or None — only a SECRET_STDIN or database verb sends any.

    A database verb always sends something (db_remote_stdin), even "", so its stdin ends at once.
    """
    if verb in DB_VERBS:
        return db_remote_stdin(verb, args, secrets)
    return stdin_for(verb, args) if verb in SECRET_STDIN else None


def helper_argv(verb, args):
    """The argv that runs `verb` locally through the root-owned helper.

    A SECRET_STDIN verb's secret is left out: it goes on the helper's stdin (helper_stdin), never on
    a command line.
    """
    checked = list(check_args(verb, args))
    if verb in SECRET_STDIN:
        del checked[SECRET_STDIN[verb][0]]
    return ["sudo", "-n", HELPER_PATH, verb] + checked


def _r34a_keep_installed_cmd(cmd):
    """`cmd` (an `… apt-get <subcommand> …` line) under bash, after the keep-installed step.

    A host whose apt pinning prefers an older version made the bootstrap's `apt-get full-upgrade -y`
    plan a downgrade, which apt refuses WHOLE under -y: not one update installed and the bootstrap
    carried on as though the host were upgraded (review 1022a). The options go straight after
    `apt-get`, unquoted on purpose so `$po` splits into `-o` and its value (a mktemp path). The
    exit status is apt's.
    """
    head, sep, tail = cmd.partition("apt-get ")
    return "bash -c %s" % shlex.quote(
        _R34A_KEEP_SH + _R34J_KEEP_SKIPPED + "; [ -n \"$kept\" ] && echo \"" + _R34A_KEPT_SAID + ":${kept%,}\"; "
        + head + sep + "$po " + tail + "; rc=$?; [ -n \"$kd\" ] && rm -rf \"$kd\"; exit $rc")


def remote_command(verb, args, merge_stderr=True):
    """The shell command that runs `verb` on a REMOTE host over SSH.

    Shell-quoted from the same validated argv, so the remote string is a rendering of the verb
    rather than a separately-maintained command. `2>&1` is kept because the existing callers read
    tool errors out of stdout; dropping it would silently change which stream messages land in.
    """
    checked = check_args(verb, args)
    if verb in _REMOTE_ACTIONS:
        # No tool to run — the helper does this one itself. A remote gets the shell form.
        return _REMOTE_ACTIONS[verb](checked)
    if verb in SECRET_STDIN:
        # The secret arrives on stdin (remote_stdin). It is copied into a root-only mktemp file and
        # the tool is given that PATH, so it is in no command line on the remote either. The file
        # rather than /dev/stdin because an SSH session's fd 0 can be a socket, which cannot be
        # re-opened by path; `cat` reads either.
        return ("f=$(mktemp) || exit 1; trap 'rm -f -- \"$f\"' EXIT; cat > \"$f\" && "
                + _SECRET_REMOTE[verb](checked) + (" 2>&1" if merge_stderr else ""))
    cmd = shlex.join(tool_argv(verb, args))
    if verb in NONINTERACTIVE:
        # The helper sets this on the child's environment; over SSH there is a shell, so the
        # familiar prefix is what goes on the wire — the same thing these commands always sent.
        cmd = "DEBIAN_FRONTEND=noninteractive " + cmd
    if verb in _R34A_KEEP_INSTALLED_VERBS:
        cmd = _r34a_keep_installed_cmd(cmd)
    if stdin_for(verb) is not None:
        # No helper on the far side to feed stdin, so the prompt is answered the old way.
        cmd = "yes | " + cmd
    return cmd + (" 2>&1" if merge_stderr else "")


def write_target(name):
    """(path, mode) for a named root-owned destination. Raises VerbError on an unknown name."""
    if name not in WRITE_TARGETS:
        raise VerbError("unknown write target")
    return WRITE_TARGETS[name]


def remote_write_command(name, content):
    """The shell command that writes `content` to a named destination on a REMOTE host.

    A remote has no helper, so this is still base64 decoded by the shell — but the path comes from
    WRITE_TARGETS rather than from a call site, base64 keeps every byte of the content inert on the
    way through the shell, and the file is replaced whole, never written over (_r40_replace_sh).

    The parent directory is created first, as the helper's write does (os.makedirs in
    do_write_file). A stock socket-activated Ubuntu 24.04 has no /etc/systemd/system/ssh.socket.d,
    so without it the redirect failed and an SSH port move on such a remote never wrote its drop-in.
    The directory is the table path's own dirname, never anything a caller passed.
    """
    path, mode = write_target(name)
    return "mkdir -p -m 755 %s && %s" % (shlex.quote(os.path.dirname(path)), _r40_replace_sh(path, mode, content))


# `base64 -d > path` wrote over the file in place, so a write cut off part-way (the SSH session dropped, the
# command timed out, the disk filled) left jail.local, an sshd or ssh.socket drop-in or a cron file empty or half
# written. The temp is a dot-name in the same directory, which none of those readers (fail2ban's *.local, sshd's
# and systemd's *.conf, cron's dotless names) takes up, and it is removed when any step fails. The rename is atomic
# within the directory.
def _r40_replace_sh(path, mode, content):
    """Shell that replaces root file `path` whole: a temp beside it, written, chmod'ed, synced, then renamed."""
    tmpl = os.path.join(os.path.dirname(path), ".%s.panel-XXXXXX" % os.path.basename(path))
    return ('t=$(mktemp %s) && { echo %s | base64 -d > "$t" && chmod %o "$t" && { sync -- "$t" 2>/dev/null || true; } '
            '&& mv -f -T "$t" %s || { rm -f -- "$t"; false; }; }'
            % (shlex.quote(tmpl), shlex.quote(base64.b64encode(content.encode()).decode()), mode, shlex.quote(path)))


def remote_content_cron_command(user, content):
    """The shell command that writes one content user's update cron on a REMOTE host.

    Same shape as remote_write_command, but the destination is per-user so it cannot live in
    WRITE_TARGETS — the path is still built here from a validated name, not passed in.
    """
    return _r40_replace_sh(_r22a_content_cron_path(_username(user)), 0o644, content)


def verbs():
    """Every verb this module knows, for tests and for the operator-facing docs."""
    return sorted(_ARGV)


def verb_validators(verb):
    """The validator list for `verb`.

    For the anti-drift test, which compares this table's STRICTNESS against the helper's — the argv
    comparison cannot, because the verbs the helper implements itself build [] on both sides
    whatever their arguments were.
    """
    return list(_ARGV[verb][0])
