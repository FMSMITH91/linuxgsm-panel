"""Connection pool, exec primitives, server control, live metrics and discovery.

Part of the SSH connection manager for remote LinuxGSM servers, which also supports local
execution for running on the panel's own machine (see the package docstring for how names
resolve across its submodules).
"""
import logging
import os
import re
import select
import shlex
import signal
import socket
import sqlite3
import stat
import subprocess  # nosec B404 - every call site below passes an argv LIST, never a shell string
import tempfile
import threading
import time
from panel.ops.ssh_manager import _lazy
paramiko = _lazy.LazyModule("paramiko")   # imported at first use: see _lazy
from panel.core import outside_services as _outside
from panel.core.config import decrypt_secret
from panel.core.stdin_chunks import stdin_bytes as _stdin_bytes, stdin_pieces as _stdin_pieces, write_channel_stdin
from panel.core.validation import HOST_RE as _HOST_RE, canonical_host, checked_key_path, global_ipv4, oserror_text
from panel.security import privileged as _priv
from panel.ops import conn_changes as _conn_changes, live_read as _live, netdev as _netdev
# ── Per-remote caches, and forgetting a host that no longer exists ────────────────────────────
# Several modules in this package memoise an answer PER HOST, keyed by RemoteServer.id. A
# remote_server table without AUTOINCREMENT (one panel/db/id_sequence.py could not rebuild) hands
# a deleted row's id straight to the next INSERT, so whatever a deleted host left behind is
# inherited by the next host added there —
# and these are read to RENDER its pages and to decide where to send a player query.
#
# game.py already closes this for its version cache, with an after_delete listener and the
# argument for why it belongs there rather than in the delete route ("the invariant belongs where
# the row goes away, not at each of the places that remove one"). Three caches were left out of
# that:
#
#   firewall._specs_cache      the host's CPU/RAM/disk/kernel/OS (hosts.HOST_FACTS_SECONDS), so a recycled
#                              id shows the deleted machine's hardware
#   hosts._pro_status_cache    Ubuntu Pro attachment + services, 24h
#   _gamedig_host_cache        the address player queries are sent to, 1h — so a new host's
#                              player counts would come from the OLD host's IP, and those counts
#                              are what "is this server empty?" is decided on
#
# REGISTERED AT THE DECLARATION rather than named in a list here, for the reason panel_state
# gives at length: a hand-kept list is an edit somebody has to remember to make somewhere else,
# and that is exactly how these three were missed.
#
# EVERY per-remote cache is registered now, the short-lived ones included. They used to be left
# out on the grounds that "they self-correct before anyone could add a host, and a tuple-keyed
# entry is not addressable by a bare row id anyway" — the second half of which was true and is the
# real reason to fix forget_remote_caches rather than to keep a list of exceptions. It drops tuple
# keys containing the id now, so registration costs nothing and the exception list is gone. What
# that list actually hid was hosts._OS_SLUG_CACHE: no expiry then, keyed ("srv", id), and NOT in
# it — a deleted host's distro slug chose the package list for whatever host took its rowid next.
_remote_caches = []


def register_remote_cache(mapping):
    """Mark `mapping` as keyed by RemoteServer.id so a deleted host is forgotten from it.

    Returns `mapping`, so a declaration can wrap itself: `_x = _core.register_remote_cache({})`.
    """
    _remote_caches.append(mapping)
    return mapping


def forget_remote_caches(remote_id):
    """Drop every per-remote memo for `remote_id`. Safe to call for an id nothing cached.

    TUPLE keys are handled as well as bare ids. Several of these memos are keyed by
    (remote id, port) or (remote id, user) — `m.pop(remote_id)` could never reach those, so
    registering such a cache would have looked like protection while doing nothing, which is
    worse than not registering it. A tuple containing the id is dropped; the worst a coincidence
    costs (a port that happens to equal a deleted host's id) is one re-read.
    """
    for m in _remote_caches:
        m.pop(remote_id, None)
        for key in [k for k in list(m) if isinstance(k, tuple) and remote_id in k]:
            m.pop(key, None)


from panel.ops.ssh_manager import (cron)  # noqa: E402,F401  (module objects: the
# reference resolves at CALL time, which is what keeps a stub on the definition site
# visible to every caller — see the package docstring.





_log = logging.getLogger("panel.ssh")


class HostKeyMismatch(ConnectionError):
    """The server presented a different SSH host key than the one we pinned.

    Possibly MITM, or the box was reinstalled. Raised instead of silently trusting the new key.
    """


class _PinPolicy:
    """Trust-on-first-use SSH host-key pinning, replacing paramiko's AutoAddPolicy.

    Not a subclass of paramiko.MissingHostKeyPolicy, so defining it does not import paramiko (see
    _lazy): SSHClient.set_missing_host_key_policy takes any object with this one method, and that
    base class has nothing else.

    AutoAddPolicy blindly trusts any key and is a MITM risk. We never pre-load keys into the
    client, so paramiko always hands the presented key here and we decide:
      • no key pinned yet → capture it (the caller persists it) and accept — first use
      • matches the pin   → accept
      • differs from pin  → reject, unless reject_on_change is False (e.g. a pre-save probe
        with nothing to compare, or a Tailscale connection already authenticated by
        WireGuard, where the tailnet — not the SSH host key — is the trust anchor).
    """

    def __init__(self, expected="", reject_on_change=True):
        self.expected = (expected or "").strip()
        self.reject_on_change = reject_on_change
        self.captured = None

    def missing_host_key(self, client, hostname, key):
        presented = "%s %s" % (key.get_name(), key.get_base64())
        if self.expected:
            if presented != self.expected and self.reject_on_change:
                raise HostKeyMismatch(
                    'The SSH host key for %s has CHANGED since it was first trusted. '
                    'This is either a man-in-the-middle attempt or the server was '
                    'reinstalled. If you reinstalled it, click "Re-trust host key" on the '
                    'server page; otherwise do NOT connect.' % hostname)
        else:
            self.captured = presented   # first contact → caller pins it


# Local subprocess execution must use the *unpatched* subprocess run inside
# eventlet's native thread pool — see _run_local() for the full rationale.
# When eventlet isn't active (standalone/CLI use) these fall back to plain subprocess.
try:
    from eventlet import tpool as _tpool
    from eventlet.patcher import original as _ev_original
    _real_subprocess = _ev_original("subprocess")
    # ...and the unpatched threading to go with it: _finish runs inside a tpool NATIVE thread,
    # where a green thread (what threading.Thread is after monkey_patch) has no hub to run on.
    _real_threading = _ev_original("threading")
    # ...and the unpatched select for those native threads' readers: monkey_patch deletes
    # select.poll and makes select.select wait in the CALLING thread's hub, which a tpool thread
    # does not run. See _readiness().
    _real_select = _ev_original("select")
    # ...and the unpatched time, for a native thread's sleep (_pause_for).
    _real_time = _ev_original("time")
except Exception:
    _tpool = None
    _real_subprocess = subprocess
    _real_threading = threading
    _real_select = select
    _real_time = time
# The unpatched Popen CLASS, held apart from the module handle above (which a test harness may
# stand a shim over): _pause_for tells a native thread's process by it.
_REAL_POPEN = _real_subprocess.Popen


# In-memory SSH connection cache, keyed by _conn_key() below.
_connections = {}
_conn_lock = threading.Lock()

# Row attributes a pooled client DEPENDS ON. The first three spell its cache key; the last two
# decide what it authenticated with. A change to any of them means the cached client is answering
# for a remote that no longer exists as described — see _register_remote_invalidation().
_CONN_IDENTITY_ATTRS = ("username", "host", "port")
_CONN_AUTH_ATTRS = ("auth_method", "auth_credential")

# remote row id -> the pool key its client was opened under. The pool is keyed by user@host:port
# because that is what identifies a connection; this remembers which key each ROW is currently
# holding, so a row whose host or user has just been rewritten can still name the entry it opened.
#
# Reconstructing the old key from SQLAlchemy attribute history does NOT work here, and the way it
# fails is quiet: after a commit every attribute is expired, so assigning to one of them leaves the
# others with no history at all — `deleted` and `unchanged` both empty. The changed attribute reads
# back correctly and the untouched ones come back None, which builds a key like "None@10.0.0.1:22"
# that matches nothing. Recording the key when it is used needs no inference.
_remote_conn_keys = {}


def _conn_key(username, host, port):
    """The pool key for a remote.

    One definition, because the bug below was that two call sites could disagree about which
    connection they were naming.
    """
    return "%s@%s:%s" % (username, host, port)


def _close_key(key):
    """Close and drop one cached client BY KEY. Returns whether there was one.

    close_connection() can only address the key its argument CURRENTLY spells, so it cannot reach
    a client whose row has since been repointed at a different host, port or user — that entry
    stays in the pool, with its socket and keepalive, for the life of the process. Addressing the
    pool by key is what makes the old entry reachable at all.
    """
    if key is None:
        return False
    with _conn_lock:
        client = _connections.pop(key, None)
        for rid in [r for r, k in _remote_conn_keys.items() if k == key]:
            del _remote_conn_keys[rid]
    if client is None:
        return False
    try:
        client.close()
    except Exception:
        _log.debug("_close_key: closing a stale SSH client failed", exc_info=True)
    return True


def _register_remote_invalidation():
    """Drop a remote's pooled SSH client whenever its row changes in a way the pool cannot see.

    WHY AN EVENT AND NOT ANOTHER CALL IN THE ROUTE. edit_remote rewrote username, host, port,
    auth_method and auth_credential and committed without closing anything. Two consequences, both
    silent: a ROTATED CREDENTIAL kept authenticating with the old one for as long as the 30-second
    keepalive held the socket open — so "I changed the key on that host" did not take effect — and
    a REPOINTED host orphaned its cache entry permanently, because close_connection builds the key
    from the row's current values and the old key was no longer spellable.

    Fixing edit_remote would have fixed edit_remote. The invariant is that a pooled client is valid
    only while the row it was opened from still names the same host and the same credential, and
    that belongs where the row changes rather than at each of the places that change it. Both old
    and new keys are closed: the old one is the orphan, the new one is the case where only the
    credential moved and the key did not.

    Never raises: a pool that failed to prune must not turn into a failed commit.
    """
    from sqlalchemy import event, inspect as _sa_inspect
    from panel.db.models import RemoteServer

    @event.listens_for(RemoteServer, "after_update")
    def _drop_stale_connection(_mapper, _connection, target):
        try:
            state = _sa_inspect(target)
            if not any(state.attrs[a].history.has_changes()
                       for a in _CONN_IDENTITY_ATTRS + _CONN_AUTH_ATTRS):
                return      # a rename or a stats-cache write must not churn the pool
            _conn_changes.note(target)      # before the closes, which yield
            # The key this ROW opened (correct even when host/user/port have just been rewritten),
            # and the key it spells NOW (the case where only the credential moved).
            _close_key(_remote_conn_keys.get(target.id))
            _close_key(_conn_key(target.username, target.host, target.port))
        except Exception:
            _log.debug("SSH pool invalidation failed for a remote update", exc_info=True)


_register_remote_invalidation()


def _register_remote_cache_invalidation():
    """Forget a host's cached answers when its row is DELETED.

    Never raises — a cache that failed to prune must not turn into a failed commit.
    """
    from sqlalchemy import event
    from panel.db.models import RemoteServer

    @event.listens_for(RemoteServer, "after_delete")
    def _forget_remote(_mapper, _connection, target):
        try:
            _conn_changes.note(target)      # a client still connecting to it is not pooled for no one
            forget_remote_caches(target.id)
        except Exception:
            _log.debug("per-remote cache prune failed for a deleted remote", exc_info=True)


_register_remote_cache_invalidation()


# Per-host (and per-account) locks for the READ-MODIFY-WRITE sequences that span more than one
# command on the host. Each of these used to be two round trips with nothing between them:
#
#   * ufw. A rule NUMBER is a position, and the auto-block reconcile (monitoring, its own green
#     thread) inserts its denies at position 1. remote_ufw_delete_rule read the firewall, decided
#     rule n was not the one keeping SSH open, and then ran `ufw delete n` — a second command, by
#     which time an insert could have moved the protected rule onto n. Every ufw MUTATION through
#     run_privileged now takes the host's lock, and the delete holds it across its read and its
#     delete, so nothing the panel does can renumber the rules in between.
#   * crontab. `crontab -l | filter > tmp; crontab tmp` replaces the WHOLE crontab, and the
#     Scheduled Tasks page runs cron.upgrade_managed_cron_tracking on every load (and the daily job
#     for every server) while an operator may be adding, editing or toggling a job on the same
#     account: two rewrites that both read before either wrote left only the second one's view, so
#     an added job vanished or a deleted one came back. Keyed by (host, account).
#
# RLocks, because the outer holder calls helpers that take the same lock again (the delete's read
# and delete; the cron upgrade's read and _rewrite_crontab). Green under eventlet's monkey_patch,
# like _conn_lock: a waiter parks its greenlet rather than blocking the hub. The panel is one
# process, so a process-local lock is the whole of it — a hand-typed `ufw` or `crontab -e` on the
# host is outside any lock the panel could hold.
_host_locks = {}
_host_locks_guard = threading.Lock()


def _host_lock_key(server):
    """What identifies `server` for a host lock: the panel's own host is one host however many
    rows name it; a remote is its row id, or its address for an unsaved row."""
    if is_local_server(server):
        return ("local", None, None)
    rid = getattr(server, "id", None)
    if rid is not None:
        return ("remote", rid, None)
    return ("addr", getattr(server, "host", None), getattr(server, "port", None))


def _host_lock(kind, server, *extra):
    key = (kind,) + _host_lock_key(server) + tuple(extra)
    with _host_locks_guard:
        lk = _host_locks.get(key)
        if lk is None:
            lk = _host_locks[key] = threading.RLock()
        return lk


def ufw_lock(server):
    """The lock every ufw change on `server` is made under (see _host_locks above)."""
    return _host_lock("ufw", server)


def crontab_lock(server, user):
    """The lock every read-modify-write of `user`'s crontab on `server` is made under."""
    return _host_lock("crontab", server, user)


def lgc_config_lock(server, user, selfname):
    """The lock every read-modify-write of a LinuxGSM instance cfg on `server` is made under.

    files.lgsm_write_config takes it; a caller that decides from a read before it writes (the
    Project Zomboid admin password) holds it across both, so a settings save cannot land between.
    """
    return _host_lock("lgsmcfg", server, user, selfname)


# The ufw verbs that CHANGE the rule list (every ufw verb but the three reads). Each is run under the
# host's ufw_lock by run_privileged, so a caller holding that lock across a read and a delete by
# number knows the numbers it read are still the numbers.
def _ufw_mutating(verb):
    return verb.startswith("ufw-") and verb not in ("ufw-status", "ufw-show-added", "ufw-stored-rules")


# How long a stopped command's process group gets after SIGTERM before SIGKILL. SIGTERM FIRST
# because of sudo: the panel can signal sudo (its real uid is the panel's) but not what sudo runs
# as root, and sudo cannot relay a SIGKILL. A SIGKILL'd sudo left the root helper and its
# journalctl running at 100% of a core for 5.5 minutes on the test VPS, parented to init. Classic
# sudo and sudo-rs both relay SIGTERM to their command (exec_nopty.c / exec/no_pty.rs), and the
# helper ends its children and exits (tools/panel-helper, READ_VERBS) -- well inside this.
_TERM_GRACE = 2.0
_GROUP_POLL = 0.05


def _group_signalable(pgid):
    """Whether process group `pgid` still has a member this process may signal (sudo, a shell)."""
    try:
        os.killpg(pgid, 0)
        return True
    except OSError:      # ESRCH: nobody left; EPERM: only processes of another user (root) left
        return False


def _pause_for(p):
    """The sleep that suits the thread `p` is collected in.

    Real beside the unpatched Popen (tpool's native threads, which have no hub to yield to), green
    beside eventlet's patched one (a request greenlet: a real sleep there would stop the whole
    hub). Without eventlet both are time.sleep.
    """
    return _real_time.sleep if type(p) is _REAL_POPEN else time.sleep


def _signal_process_tree(p):
    """Stop a Popen and its entire process group, so no grandchildren are left orphaned.

    SIGTERM to the group; then, once `p` has exited and the group has nothing left this process
    may signal -- or _TERM_GRACE has passed -- SIGKILL to the group, for anything of ours that
    ignored the SIGTERM. Waiting for the group, not just `p`, matters when `p` is a shell: it
    exits at once while the sudo under it is still relaying, and a SIGKILL then would orphan the
    root command all over again.

    Signals only: it never touches p's pipes, because the capped readers own them (see
    _collect_capped); it reaps `p` when `p` exits. Never raises.
    """
    try:
        pgid = os.getpgid(p.pid) if hasattr(os, "killpg") and hasattr(os, "getpgid") else None
    except Exception:
        pgid = None          # already reaped: there is no group left to signal
    if pgid is None:
        _kill_quietly(p)     # Windows / no process groups / gone
        return
    _killpg_quietly(pgid, signal.SIGTERM)
    deadline = time.monotonic() + _TERM_GRACE
    try:
        p.wait(timeout=_TERM_GRACE)
    except Exception:
        _log.debug("a command outlived its SIGTERM grace", exc_info=True)
    pause = _pause_for(p)
    while _group_signalable(pgid) and time.monotonic() < deadline:
        pause(_GROUP_POLL)
    if _group_signalable(pgid):
        _killpg_quietly(pgid, signal.SIGKILL)


def _killpg_quietly(pgid, sig):
    try:
        os.killpg(pgid, sig)
    except OSError:
        pass                 # the group is gone, or only another user's processes are left in it


def _kill_quietly(p):
    try:
        p.kill()
    except Exception:  # nosec B110 - killing an already-dead process is the expected race
        pass           # here, and there is nothing left to do about it either way.


def _kill_process_tree(p):
    """Kill a Popen and its entire process group, and reap it so it doesn't linger as a zombie.

    Reaped with wait(), not communicate(): communicate() READS the pipes, and a capped reader may
    still be reading them. Under eventlet that second reader raised "Second simultaneous read on
    fileno N" (swallowed here), and in native threads the two split the output between them.
    """
    _signal_process_tree(p)
    _reap(p, 5)


def _reap(p, grace):
    """Collect a killed `p`'s exit status, waiting at most `grace` seconds for it. Never raises.

    A `p` still running after that is one the kill could not reach; it is not waited for.
    subprocess reaps it later: Popen.__del__ files an unreaped child for the next Popen to collect.
    """
    try:
        p.wait(timeout=grace)
    except Exception:
        _log.debug("a killed command had not exited; subprocess reaps it later", exc_info=True)


def _already_escalated(cmd):
    """True when `cmd` carries its own escalation, so `sudo bash -c` must not wrap it again.

    A named function rather than an inline condition because it cannot be reached from a test
    otherwise: tools/nosudo_runner replaces _run_local wholesale and blocks anything with
    sudo=True before the real body runs, so the branch this decides is invisible to the suite.

    It used to be `cmd.strip().startswith("sudo") or "sudo -u" in cmd`, and that second half was a
    SUBSTRING match over the whole command. Any command that merely MENTIONED `sudo -u` — inside a
    quoted argument, a grep pattern, a config line being written — skipped the wrap and ran
    UNPRIVILEGED, which for a caller that asked for root is a silent failure rather than an error.
    A caller that builds its own escalation passes sudo=False and never arrives here, so only the
    leading form is a real "already escalated".
    """
    return cmd.strip().startswith("sudo ")


def _run_local(cmd, timeout=30, sudo=False, stdin_text=None):
    """Run a command locally on the panel's own machine.

    If the command already uses privilege escalation, don't double-wrap. `stdin_text`, when given,
    is the command's stdin (a secret that must not be in the command — see run_privileged).

    NOTE: eventlet monkey-patches subprocess. Its green subprocess is unreliable
    when called from a WSGI green thread (an API handler) — the child can be
    reaped before it finishes its work, so e.g. a crontab write silently no-ops
    while returncode is still 0. We therefore run the *original* (unpatched)
    subprocess inside eventlet's native thread pool (tpool), which both avoids
    that bug and keeps the event hub from blocking on long commands.
    """
    if not sudo:
        full_cmd = cmd
    elif _already_escalated(cmd):
        full_cmd = cmd  # already escalated
    else:
        # The test above used to be `startswith("sudo") or "sudo -u" in cmd`, and the second half
        # was a SUBSTRING match against the whole command. Any command that merely mentioned
        # `sudo -u` — inside a quoted argument, a grep pattern, a config line being written —
        # skipped the wrap and ran UNPRIVILEGED, which for a caller that asked for root is a
        # silent failure rather than an error. Nothing reaches it today (every caller that builds
        # its own `sudo -u` passes sudo=False, which never gets here), so this is a landmine
        # removed rather than a bug fixed — but it is exactly the kind that goes off years later.
        #
        # Wrap the WHOLE command in `sudo bash -c` (like the remote path) so pipes and
        # redirects run under root too. `sudo {cmd}` would only elevate the first command
        # in a pipe — e.g. `sudo yes | ufw delete N` runs ufw as the panel user ("need to
        # be root").
        full_cmd = f"{_R20A_SUDO_C}sudo bash -c {_quote(cmd)}"

    return _exec_local_shell(full_cmd, timeout=timeout, stdin_text=stdin_text)


# Popen options shared by both local paths. start_new_session puts the child in a NEW process group
# so that on timeout we can kill the whole group — subprocess's own timeout kills only the direct
# child, and grandchildren (a stuck LinuxGSM command) are orphaned and run forever, burning CPU.
# (Observed: mods commands stuck at ~100% CPU for hours.) The pipes are BINARY: _finish reads
# them with a byte ceiling and decodes with errors="replace" itself (see _decode_output), which
# matches the paramiko path — command output is game-server output (player names, mod chatter,
# latin-1 logs) and is NOT guaranteed valid UTF-8; a strict decode would raise, get swallowed, and
# return rc=-1 with empty output — indistinguishable from "the command printed nothing".
# stdin=DEVNULL, not the default of inheriting: a privileged child must never be handed the
# panel's own stdin. The helper's Python-implemented verbs used to read stdin to EOF whether or
# not they wanted a payload, so a panel whose fd 0 was a pipe or tty -- anything but the systemd
# unit -- hung every such verb for its caller's full timeout. Both ends are fixed; this one stops
# a child from reaching the panel's input at all, which is right regardless of what it does with it.
_POPEN_KW = dict(stdout=_real_subprocess.PIPE, stderr=_real_subprocess.PIPE,
                 start_new_session=True, stdin=_real_subprocess.DEVNULL)


def _decode_output(b):
    """Bytes from a pipe -> the text Popen(text=True) would have produced from them.

    UTF-8 with errors="replace", and universal newlines (CRLF and a bare CR both become LF).
    """
    return b.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")


def _decode_command_output(b):
    """Bytes a local or Tailscale command wrote -> text, as the paramiko transport returns it.

    A bare CR is KEPT: CRLF becomes LF, and nothing else changes. Turning a lone CR into a line
    break (what _decode_output does, as Popen(text=True) did before it) split every redraw a game
    console writes into a line of its own. Paper's JLine console rewrites the input line with a CR
    after each keystroke, so a command typed into a server on the panel's own host showed as
    "> s", "> st", "> sta"... one line per letter, where a remote host's console showed the one
    command; terminal.render applies the CR as an overwrite, which needs it to still be there.
    """
    return b.decode("utf-8", errors="replace").replace("\r\n", "\n")


# How long a reader may still be draining after the command it reads has exited on its own: a
# grandchild holding the pipe open gets this, not the caller's whole timeout over again. ONE
# deadline for all of a command's readers, not one each.
_READER_GRACE = 5
# ...and after a KILL. A killed tree's pipes reach EOF at once, so a pipe still open by then is held
# by something the kill could not reach -- from the panel's own account, the root helper and what
# it runs under sudo -- and waiting for that only delays the answer. Measured on the test VPS: a
# `journal` read with a 1s timeout answered after 8.6s, and a stand-in the kill missed held a 1s
# timeout for 16s (11s under eventlet).
_KILL_GRACE = 1
# How often a reader with nothing to read checks whether it has been told to stop.
_READER_POLL = 0.1


def _keep_capped(buf, chunk, cap, flags):
    """Append what fits of `chunk` under `cap` to `buf`; flag the rest as truncated."""
    room = cap - len(buf)
    if room > 0:
        buf.extend(chunk[:room])
    if len(chunk) > max(room, 0):
        flags["truncated"] = True


def _fileno(stream):
    """`stream`'s descriptor, or None when it has none (a test's in-memory stream)."""
    try:
        fd = stream.fileno()
    except (AttributeError, OSError, ValueError):     # io.UnsupportedOperation is both of the last
        return None
    return fd if isinstance(fd, int) else None


def _readiness(sel, fd):
    """`ready(seconds) -> bool`: whether `fd` can be read without blocking (data, EOF or an error).

    `sel` is the select module that matches the reader's kind of thread (see _collect_capped).
    poll() where it has one, which has no FD_SETSIZE ceiling. eventlet's patched module has none --
    monkey_patch deletes it -- and its select() waits in the hub instead, which has no ceiling
    either and lets every other greenlet run meanwhile.
    """
    if hasattr(sel, "poll"):
        poller = sel.poll()
        poller.register(fd, sel.POLLIN | sel.POLLPRI)     # hang-up and errors are always reported
        return lambda seconds: bool(poller.poll(seconds * 1000))
    return lambda seconds: bool(sel.select([fd], [], [], seconds)[0])


def _until_readable(stream, sel, stop):
    """`wait() -> bool`: True once `stream` can be read, False once the reader is told to stop."""
    fd = _fileno(stream)
    if fd is None or sel is None:
        return lambda: not stop["now"]          # nothing to wait on: the read itself is the wait
    ready = _readiness(sel, fd)

    def wait():
        while not stop["now"]:
            if ready(_READER_POLL):
                return True
        return False
    return wait


def _pump_capped(stream, buf, cap, flags, stop=None, sel=None):
    """Read `stream` to EOF into `buf`, keeping its first `cap` bytes and discarding the rest.

    It returns early, keeping what it has read, once `stop["now"]` is set. It never blocks in a
    read: it waits for readiness in _READER_POLL slices and checks `stop` between them and between
    reads, so a pipe that something unkillable holds open -- or keeps writing to -- cannot hold it
    past the collector's grace. The collector closes the pipe only after this has returned.
    """
    rd = getattr(stream, "read1", None) or stream.read
    wait = _until_readable(stream, sel, stop if stop is not None else {"now": False})
    try:
        while wait():
            chunk = rd(65536)
            # b"" at EOF, or "" -- a str: eventlet's green read answers that when its descriptor is
            # closed under it. Either ends the read, and neither is data to keep.
            if not chunk:
                return
            _keep_capped(buf, chunk, cap, flags)
    except (OSError, ValueError):
        return          # the pipe was closed under us (a kill); what was read is kept


def _feed_stdin(p, stdin_bytes):
    """Write `stdin_bytes` (when there are any) to `p`'s stdin, then close it so `p` sees EOF."""
    try:
        for piece in (_stdin_pieces(stdin_bytes) if stdin_bytes else ()):
            p.stdin.write(piece)
    except (OSError, ValueError):
        pass            # the command exited without reading it all; its rc says what happened
    finally:
        try:
            p.stdin.close()
        except (OSError, ValueError):
            # Already closed by the exit or a kill — there is nothing left to close.
            pass


def _signalling(target, done):
    """`target`, wrapped to set the Event `done` when it returns, however it returns."""
    def run(*args):
        try:
            target(*args)
        finally:
            done.set()
    return run


def _reader_jobs(p, bufs, cap, flags, stdin_bytes, stop=None, sel=None):
    """(target, args, pipe) per _collect_capped thread: a capped pump per pipe, and the stdin feed.

    `pipe` is what the collector closes once that thread has finished: the pump's stream, or None
    for the feed, which closes stdin itself.
    """
    # `bufs` pairs with (p.stdout, p.stderr); a stream that is None (no pipe) gets no pump.
    jobs = [(_pump_capped, (stream, buf, cap, flags, stop, sel), stream)
            for stream, buf in zip((p.stdout, p.stderr), bufs) if stream is not None]
    if p.stdin is not None:
        jobs.append((_feed_stdin, (p, stdin_bytes), None))
    return jobs


def _start_readers(jobs, threads):
    """Run each job in a daemon `threads`.Thread: [(pipe, Event set when it returns)] per job."""
    readers = []
    for target, args, pipe in jobs:
        done = threads.Event()
        threads.Thread(target=_signalling(target, done), args=args, daemon=True).start()
        readers.append((pipe, done))
    return readers


def _await_all(readers, grace):
    """Wait for every reader's Event, `grace` seconds in all -- one deadline, not one each."""
    deadline = time.monotonic() + grace
    for _pipe, done in readers:
        done.wait(max(0.0, deadline - time.monotonic()))


def _close_pipe_quietly(pipe):
    """Close our end of a pipe; one already closed, or a stand-in with no close(), is fine.

    Not named _close_quietly: that is the SSH-client closer below, and the second def of one name
    in a module silently replaces the first, which is what the merge that brought both in did.
    """
    try:
        pipe.close()
    except (AttributeError, OSError, ValueError):
        _log.debug("closing a command's pipe", exc_info=True)


def _release_pipes(readers, stop):
    """Stop every reader, and close each pipe whose reader has let go of it.

    Never a pipe whose reader is still in it. eventlet allows ONE waiter per descriptor, and a
    native read is not woken by a close at all: it would keep waiting on a descriptor number that
    the next open() may already have been handed. A reader that has not let go within a few polls
    keeps its pipe, which is closed with the reader's stream when that reader ends.
    """
    stop["now"] = True
    _await_all(readers, _READER_POLL * 5)
    for pipe, done in readers:
        if pipe is not None and done.is_set():
            _close_pipe_quietly(pipe)


def _wait_or_kill(p, timeout, kill, readers):
    """Wait for `p` to exit, then for its readers: its exit status, or None when it was killed.

    A `p` that outlives `timeout` is killed, its readers get _KILL_GRACE instead of _READER_GRACE,
    and the caller reaps it.
    """
    try:
        rc = p.wait(timeout=timeout)
    except (_real_subprocess.TimeoutExpired, subprocess.TimeoutExpired):
        kill()
        _await_all(readers, _KILL_GRACE)
        return None
    _await_all(readers, _READER_GRACE)
    return rc


def _collect_capped(p, timeout, kill, threads, stdin_bytes=None, cap=None):
    """communicate(), with a ceiling on what is KEPT and a bound on how long it takes.

    -> (out, err, rc, truncated) as bytes, or None when the command outlived `timeout` (it has been
    killed and reaped by then, and its pipes closed).

    communicate() buffers everything a command writes until it exits, and the two subprocess
    transports used it: a remote reached over Tailscale that answers a five-second metrics probe
    with gigabytes grew the panel until the OOM killer ended it, taking every other host's
    management with it — and the next poll did it again. The paramiko path has had an 8 MB
    ceiling all along. This is the same rule for these two: each stream is read in its own thread
    (reading one to EOF first deadlocks the moment the other fills its pipe), the first `cap` bytes
    are kept, and the rest is read and DISCARDED rather than left unread, so a command still
    writing is not blocked into outliving its timeout.

    BOUNDED: it answers within `timeout` plus _KILL_GRACE -- plus, when `kill` is
    _signal_process_tree, up to its _TERM_GRACE -- however the command's descendants behave.
    `kill` only signals (and may wait for `p`); the readers get _KILL_GRACE to reach EOF, are told
    to stop, and each pipe is closed once its reader has returned (one reader per descriptor:
    never communicate(), which is a second). Then p is reaped. What the kill cannot reach (the
    root helper under sudo, from the panel's account) is told by sudo's relayed SIGTERM and ends
    itself (tools/panel-helper, READ_VERBS); it is not waited for.

    `threads` is the caller's to choose, as a threading MODULE: the unpatched one inside tpool,
    where a green thread has no hub to run on; the patched (green) one in a request greenlet,
    where a native thread would block the hub on every read. Its Thread runs the readers and its
    Event says when each has finished — one module for both. Measured under eventlet: a green
    Event set from a native thread wakes nobody, whether the waiter is a greenlet or another
    native thread (the wait runs its full timeout), and a native Event waited on in a greenlet
    stops the whole hub while it waits, the green readers that would set it included. The readers'
    select module follows the same choice; `stop` is a plain flag either kind can read.

    Waited on those Events, never with Thread.join(timeout=...): under eventlet on Python 3.13+
    (Ubuntu 26.04) a green join that runs out of time RAISES eventlet.timeout.Timeout, a
    BaseException, which went straight through _run_via_ssh_cli's `except Exception` and every
    one above it, out of the request or background loop that asked.
    """
    cap = _MAX_OUTPUT_BYTES if cap is None else cap
    out, err = bytearray(), bytearray()
    flags, stop = {"truncated": False}, {"now": False}
    sel = _real_select if threads is _real_threading else select
    readers = _start_readers(_reader_jobs(p, (out, err), cap, flags, stdin_bytes, stop, sel),
                             threads)
    try:
        rc = _wait_or_kill(p, timeout, kill, readers)
    finally:
        _release_pipes(readers, stop)
    if rc is None:
        _reap(p, _KILL_GRACE)
        return None
    return bytes(out), bytes(err), rc, flags["truncated"]


def _finish(p, timeout, stdin_text=None):
    """Collect a started process: (stdout, stderr, rc), killing the whole group on timeout."""
    res = _collect_capped(p, timeout, kill=lambda: _signal_process_tree(p),
                          threads=_real_threading,
                          stdin_bytes=_stdin_bytes(stdin_text))
    if res is None:
        return "", "Command timed out", -1
    out, err, rc, truncated = res
    if truncated:
        _log.warning("local command output exceeded %d bytes and was truncated", _MAX_OUTPUT_BYTES)
    return _decode_command_output(out).strip(), _decode_command_output(err).strip(), rc


def _in_tpool(fn):
    """Run `fn` in eventlet's native thread pool when eventlet is active — see _run_local()."""
    if _tpool is not None:
        return _tpool.execute(fn)
    return fn()


def _exec_local_shell(shell_cmd, timeout=30, stdin_text=None):
    """Run a composed SHELL command on the panel's own machine.

    The literal ["/bin/bash", "-c", ...] is written out here rather than passed in: an argv that
    arrives as a variable reads to CodeQL as an arbitrary command line, and this is the path where
    a composed string genuinely does reach a shell. Keeping the list literal at the call keeps the
    two local paths distinguishable — this one interprets a command, _exec_local_argv() does not.
    """
    def _do():
        p = None
        try:
            kw = dict(_POPEN_KW)
            if stdin_text is not None:
                kw["stdin"] = _real_subprocess.PIPE
            p = _real_subprocess.Popen(["/bin/bash", "-c", shell_cmd], **kw)
            return _finish(p, timeout, stdin_text=stdin_text)
        except Exception:
            # Never surface raw exception text — it can flow into API responses
            # (CodeQL py/stack-trace-exposure). Log it; callers act on rc == -1.
            _log.debug("local command failed", exc_info=True)
            if p is not None:
                _kill_process_tree(p)
            return "", "command execution error", -1

    return _in_tpool(_do)


def _exec_local_argv(argv, timeout=30, stdin_text=None):
    """Run an ARGUMENT VECTOR on the panel's own machine — no shell involved at any point.

    Only privileged.py builds the vectors that reach here, from its fixed verb table, so every
    element is either a literal or a value that passed a validator.

    In C.UTF-8 with no LANGUAGE (_r20a_c_env): these are `sudo -n <helper> …` and privileged
    tools, read by their English words — sudo's own refusal included, which sudo words in the
    language of the environment it was started in. The helper rebuilds its children's environment
    itself (a game started through it never saw this one), so only what sudo and a directly-run
    tool say changes.
    """
    def _do():
        p = None
        try:
            kw = dict(_POPEN_KW)
            kw["env"] = _r20a_c_env()
            if stdin_text is not None:
                kw["stdin"] = _real_subprocess.PIPE
            p = _real_subprocess.Popen(argv, **kw)
            return _finish(p, timeout, stdin_text=stdin_text)
        except Exception:
            _log.debug("local command failed", exc_info=True)
            if p is not None:
                _kill_process_tree(p)
            return "", "command execution error", -1

    return _in_tpool(_do)


def _last_lines(text, n):
    """The last `n` lines of `text` — what `| tail -n` did, without needing a shell to do it."""
    return "\n".join((text or "").splitlines()[-n:])


def _wait_for_dpkg_lock(server, timeout=180):
    """Block until apt/dpkg has released its frontend lock, or `timeout` passes.

    Was `while fuser /var/lib/dpkg/lock-frontend; do sleep 1; done` — a loop running as root, whose
    only exit was the outer command timeout. The Python version has an explicit deadline, so a host
    whose lock never clears stops waiting instead of holding the connection open to the last second.

    Only fuser's own "nothing holds it" (exit 1) is a free lock. Any other non-zero (-1 for a probe
    that timed out or a host that did not answer, 2 or 127 for a helper or host that cannot run it)
    is no answer, and read as "free" step 1 went on while cloud-init still held apt. Three of
    those in a row and the wait gives up (False) rather than spending the whole timeout on a host
    that can never answer; apt itself then reports a lock it meets.
    """
    deadline = time.time() + timeout
    unread = 0
    while time.time() < deadline:
        _, _, rc = run_privileged(server, "dpkg-lock-held", [], timeout=10, merge_stderr=False)
        if rc == 1:          # fuser: no process holds the file
            return True
        unread = 0 if rc == 0 else unread + 1
        if unread >= 3:
            _log.warning("dpkg lock: could not be checked (rc=%s); going on without it", rc)
            return False
        time.sleep(1)
    return False


def _restart_sshd(server, timeout=20):
    """Restart the SSH daemon.

    Debian/Ubuntu call the unit `ssh`, others `sshd`, and the panel has always tried both — that was
    `systemctl restart ssh || systemctl restart sshd`, one shell string. Two verbs and an `if` say
    the same thing without one.
    """
    out, err, rc = run_privileged(server, "service-restart", ["ssh"], timeout=timeout)
    if rc != 0:
        out, err, rc = run_privileged(server, "service-restart", ["sshd"], timeout=timeout)
    return out, err, rc


def _f2b_reload(server, timeout=30):
    """Make fail2ban pick up a changed config.

    Ask it to reload, then fall back to the unit's own reload and finally a restart. Was a
    `a || b || c` chain in one root shell.
    """
    for verb, args in (("f2b-reload", []), ("service-reload", ["fail2ban"]),
                       ("service-restart", ["fail2ban"])):
        out, err, rc = run_privileged(server, verb, args, timeout=timeout)
        if rc == 0:
            break
    return out, err, rc


def is_local_server(server):
    """Check if a server record represents the local machine.

    Total on purpose: getattr for both attributes, so a partial record (or None) answers "not
    local" instead of raising. This is consulted before every command now, including from
    run_privileged, and an AttributeError here would surface as a failed firewall action rather
    than as the malformed record it actually is.
    """
    return bool(getattr(server, "is_local", False)
                or getattr(server, "auth_method", None) == "local")


_HELPER_STATE = {"present": None}


def helper_present(recheck=False):
    """Whether the root-owned privileged helper is installed on THIS machine.

    Cached: this is consulted on every privileged call and the answer only changes when the
    operator re-runs install.sh.
    """
    if recheck or _HELPER_STATE["present"] is None:
        try:
            _HELPER_STATE["present"] = (os.path.isfile(_priv.HELPER_PATH)
                                        and os.access(_priv.HELPER_PATH, os.X_OK))
        except Exception:
            _HELPER_STATE["present"] = False
    return _HELPER_STATE["present"]


def helper_on_disk():
    """Whether the helper is on disk and executable NOW: a fresh stat, for the debug report.

    Read-only on purpose: it never writes _HELPER_STATE. A diagnostic must not switch this
    process's privilege path mid-flight; the cached answer is what the process is using, and the
    report prints the two side by side (an install.sh run that placed the helper without
    restarting the panel leaves them different)."""
    try:
        return os.path.isfile(_priv.HELPER_PATH) and os.access(_priv.HELPER_PATH, os.X_OK)
    except Exception:  # noqa: BLE001 - unreadable is "not usable"
        return False


def privileged_outcome(path, out, err, rc):
    """One fixed token -- ok, refused, unknown_verb, timeout or failed -- for how a local
    privileged call on THIS machine ended, for the debug report's counters. stderr is reduced to a
    class here and never kept: a sudo refusal can name the account ("<user> is not in the sudoers
    file")."""
    if rc == 0:
        return "ok"
    text = "%s\n%s" % (out or "", err or "")
    if rc == -1 and "timed out" in text:
        return "timeout"
    from panel.ops.ssh_manager import firewall as _fw   # lazy: firewall imports this module
    if _fw._SUDO_REFUSED_RE.search(text):
        return "refused"
    if path == "helper" and rc == 2 and "unknown verb" in text:
        return "unknown_verb"
    return "failed"


def note_privileged(verb, path, res):
    """Count one finished local privileged call in runtime_stats' "privileged" group.

    Keys are "<verb>|<outcome>" and "via|<path>" (helper / root / shell), plus the latest verb to
    be refused or to time out. Verb names come from privileged.py's fixed table. CANNOT RAISE: it
    sits in the result path of every privileged call, and an exception here would turn a
    finished call into a failed one."""
    try:
        from panel.core import runtime_stats as _rs
        out, err, rc = res
        outcome = privileged_outcome(path, out, err, rc)
        name = verb if isinstance(verb, str) and len(verb) <= 64 else "?"
        _rs.bump("privileged", "%s|%s" % (name, outcome))
        _rs.bump("privileged", "via|%s" % path)
        if outcome in ("refused", "timeout", "unknown_verb"):
            _rs.put("privileged", "last|%s" % outcome, name)
    except Exception:  # noqa: BLE001 - instrumentation must never change the call's answer  # nosec B110
        pass


def write_root_file(server, target, content, timeout=15):
    """Write `content` to a NAMED root-owned destination (see privileged.WRITE_TARGETS).

    The name is the only argument. Locally the helper does the write itself, reading the content
    from its stdin — so the content never becomes part of a command at all, which is what the old
    `echo '<base64>' | base64 -d > <path>` did to it. Remotely there is no helper, so the base64
    form remains, but the path is looked up rather than interpolated from a call site.
    """
    if not is_local_server(server):
        return run_command(server, _priv.remote_write_command(target, content),
                           timeout=timeout, sudo=True)
    if helper_present():
        return _exec_local_argv(_priv.helper_argv("write-file", [target]), timeout=timeout,
                                stdin_text=content)
    # Pre-helper hosts: the path still comes from the table, not from the caller.
    return _run_local(_priv.remote_write_command(target, content), timeout=timeout, sudo=True)


def write_content_cron(server, content_user, body, timeout=15):
    """Write one content user's weekly update cron.

    Per-user destination, so it cannot be a WRITE_TARGETS name — the path is still built from the
    validated user name, never passed in.
    """
    if not is_local_server(server):
        return run_command(server, _priv.remote_content_cron_command(content_user, body),
                           timeout=timeout, sudo=True)
    if helper_present():
        return _exec_local_argv(_priv.helper_argv("content-cron-write", [content_user]),
                                timeout=timeout, stdin_text=body)
    return _run_local(_priv.remote_content_cron_command(content_user, body),
                      timeout=timeout, sudo=True)


def run_privileged(server, verb, args=(), timeout=30, merge_stderr=True, sudo=True, secrets=None):
    """Run a privileged VERB (see privileged.py) against `server`.

    `secrets`: a database verb's sign-in and password ({"admin": (user, password), "pw": ...}).
    They go on stdin on every path; databases._verb scrubs them out of whatever comes back.

    Local, helper installed:  sudo -n <helper> <verb> <args...>   — argv, no shell anywhere.
    Local, helper missing:    the old `sudo bash -c '<command>'` path.
    Remote:                   the same verb rendered as a command over SSH.

    The fallback is not decoration. An existing install only gains the helper when install.sh is
    next run, and the panel's own self-update cannot place a root-owned file outside its checkout —
    so between an upgrade and that run, a host has the new code and no helper. Without the fallback
    every privileged action on that host would fail.

    What that means for the sudoers grant depends on the host, and install.sh decides per host:
    where the three root-owned pieces landed (the helper, db_maintenance.py and the installer
    itself) it writes a grant permitting exactly one command, the helper, and the boundary is real.
    Where they did not, the host keeps NOPASSWD:ALL, because it still falls back to the line below
    and narrowing under that would break every privileged action rather than secure anything. The
    installer prints which one it wrote; SECURITY.md carries the full account.
    """
    if _ufw_mutating(verb):
        with ufw_lock(server):
            return _run_privileged(server, verb, args, timeout, merge_stderr, sudo)
    return _run_privileged(server, verb, args, timeout, merge_stderr, sudo, secrets)


# The locale a privileged verb's tool runs in when it is rendered as shell: a remote, or the panel's
# own host before the helper is installed. The helper already runs every verb's child in C.UTF-8
# (_clean_env in tools/panel-helper), so on those paths ufw, apt and the rest printed whatever
# language the HOST was set to — Ubuntu's sudo PAM stack loads /etc/default/locale, LANGUAGE
# included — while the panel reads their output by its English words (ufw's `Default: deny
# (incoming)`, which a German host prints as `Voreinstellung: … (eingehend)`; its `Status:` line
# is left untranslated). C.UTF-8 rather than C keeps UTF-8 file names
# and comments intact, as the helper does; LANGUAGE is dropped because gettext honours it over
# LC_ALL whenever the locale is anything but plain C. No verb rendered here starts a game server
# (lgsm-command and cron-run-now are local-only, see privileged.LOCAL_ONLY_VERBS), so no game inherits it.
_R19A_C_LOCALE = "export LC_ALL=C.UTF-8 LANG=C.UTF-8; unset LANGUAGE; "

# The same for sudo's OWN words. _R19A_C_LOCALE runs inside the `sudo bash -c`, after sudo has
# already spoken: sudo picks its message language from the environment it was STARTED in, so on a
# German host a refusal read `sudo: Ein Passwort ist notwendig`, which no refusal matcher here
# (firewall._SUDO_REFUSED_RE, monitoring._SUDO_PROMPT_RE) knows, and a refused read was reported
# "unreadable", or "the host did not answer", rather than "sudo refused". Assignments before the
# command set sudo's own environment; LANGUAGE is emptied because gettext honours it over LC_ALL
# for any locale but plain C. sudo then passes LC_ALL and LANGUAGE on to the command (classic
# sudo's env_keep lists them, and a kept variable wins over PAM's /etc/default/locale), so every
# root command wrapped this way runs in C.UTF-8 too. That is the locale every parser of their
# output wants; none of them starts a game server (game commands build their own `sudo -u` and
# pass sudo=False, so they never reach this wrap). sudo-rs has no message catalog (its own words
# are English already), and it too keeps LC_ALL and LANGUAGE for the command (measured on 0.2.2;
# its env_check list holds both), so the wrapped command runs in C.UTF-8 under either sudo.
_R20A_SUDO_C = "LC_ALL=C.UTF-8 LANGUAGE= "


def _r20a_c_env():
    """Return this process's environment in C.UTF-8 with an EMPTY LANGUAGE.

    For a privileged argv or shell (`sudo -n <helper>`, `sudo <verb>`, a tool run as root), whose
    words the caller matches. Empty rather than removed, as _R20A_SUDO_C has it: sudo keeps a
    LANGUAGE the caller set, and fills in an unset one from /etc/default/locale through PAM, which
    gettext then honours over LC_ALL. The helper rebuilds its own children's environment
    (_clean_env), so on that path only what sudo and the helper say changes.
    """
    env = dict(os.environ)
    env["LC_ALL"] = "C.UTF-8"
    env["LANG"] = "C.UTF-8"
    env["LANGUAGE"] = ""
    return env


def _run_privileged(server, verb, args, timeout, merge_stderr, sudo, secrets=None):
    """run_privileged's body — every transport. See run_privileged."""
    # A verb with a SECRET argument (privileged.SECRET_STDIN), and every database verb, sends it on
    # stdin on every path below, and no command line carries it. Passed only when there is one, so
    # a transport stubbed without the keyword still sees exactly the call it always did.
    _secret_in = _priv.remote_stdin(verb, args, secrets)
    _secret_kw = {"stdin_text": _secret_in} if _secret_in is not None else {}
    if not is_local_server(server):
        return run_command(server, _R19A_C_LOCALE + _priv.remote_command(verb, args, merge_stderr=merge_stderr),
                           timeout=timeout, sudo=sudo, **_secret_kw)

    # sudo=None ESCALATES here: this is a privileged verb on the panel's own machine, and the row's
    # sudo_enabled is not consulted. That field is a REMOTE's SSH setting (whether the account the
    # panel signs in as may `sudo bash -c`), and run_command already ignores it on this host. It
    # used to decide this branch, so a local row with it off — the panel creates that row with it
    # on, but the real test panel's was inserted by a probe script without it — sent `ufw status
    # numbered` straight to ufw as the panel's account, beside a helper the sudoers grant lets it
    # run, and the host's Firewall card answered permission_denied. Escalating means the helper
    # where it is installed and the pre-helper `sudo bash -c` form below where it is not. Only an
    # explicit sudo=False runs the tool directly — still argv, no root.
    use_sudo = True if sudo is None else sudo
    if not use_sudo:
        return _exec_local_argv(_priv.tool_argv(verb, args), timeout=timeout,
                                stdin_text=_priv.stdin_for(verb, args))

    if helper_present():
        out, err, rc = _exec_local_argv(_priv.helper_argv(verb, args), timeout=timeout,
                                        stdin_text=_priv.helper_stdin(verb, args, secrets))
        note_privileged(verb, "helper", (out, err, rc))
        if merge_stderr:
            # The shell form used `2>&1`, and callers read tool errors out of stdout. Merge here so
            # switching transport does not move a message from one stream to the other.
            return ("\n".join(x for x in (out, err) if x)).strip(), "", rc
        return out, err, rc

    # No helper on this host yet: the pre-helper path, byte-for-byte.
    res = _run_local(_R19A_C_LOCALE + _priv.remote_command(verb, args, merge_stderr=merge_stderr),
                     timeout=timeout, sudo=True, **_secret_kw)
    note_privileged(verb, "shell", res)
    return res



def _ssh_connect_timeout():
    """Connection timeout in seconds, from config's `ssh_timeout`.

    It is documented in the README and has always been declared in DEFAULT_CONFIG, but nothing read
    it: the paramiko path hardcoded 15 and the ssh-CLI path 12, so the documented knob did nothing
    and the two disagreed.
    """
    try:
        from panel.core.config import load_config, _r15a_cfg_int
        # Not int(): a hand-edited `true` is 1, a one-second timeout on every SSH call.
        return max(1, min(_r15a_cfg_int(load_config().get("ssh_timeout", 10), 10), 120))
    except Exception:
        return 10


def get_connection(server, force_new=False, pooled=True):
    """Get or create a cached SSH connection to a remote server.

    For local servers, returns None (no SSH needed).

    `pooled=False` builds the client exactly the same way — same auth methods, same host-key
    pinning, same timeouts — and then does NOT put it in the pool. The caller owns it and must
    close it.

    That exists for the interactive terminal, and the reason is the pooling step at the bottom of
    this function: `_connections[key] = client` (in _pool_client) runs even under force_new, so a
    caller that took a "fresh" client and later closed it would be closing the one every other panel
    operation had started using. A long-lived shell channel needs its own client for the same reason
    — an `invoke_shell` sitting on the pooled transport ties every command on that host to the
    lifetime of somebody's browser tab. Duplicating the connect logic here instead would mean a
    second implementation of host-key pinning, which is the last thing that should have two copies.
    """
    if is_local_server(server):
        return None

    key = _conn_key(server.username, server.host, server.port)
    read_at = _conn_changes.read_at(server)
    cached = _live_pooled_client(key, force_new)
    if cached is not None:
        return cached

    client = _open_client(server)
    _keep_warm(client)

    if not pooled:
        return client      # caller owns it — see the docstring
    _conn_changes.refuse_replaced(server, read_at, client)
    return _pool_client(server, key, client, force_new)


def _open_client(server):
    """A new SSHClient for `server`: host key checked, logged in, and pinned on first contact.

    Every failure closes the client before it propagates, and the exception propagates unchanged.
    A refused connection used to be left open: paramiko's connect() starts its Transport thread
    and socket before the host-key check or the login can fail, and closes neither when one does.
    Measured on the test host: three connects refused for a wrong pinned key left three Transport
    threads and three ESTABLISHED sockets, all still there 30 s later. sshd drops its side after
    LoginGraceTime, but a man-in-the-middle, the one endpoint the pin exists to refuse, can hold
    them for good, and the monitor's host probe adds one per host per pass.
    """
    # Pin the server's SSH host key (TOFU). Tailscale connections are already
    # authenticated by WireGuard, so there the tailnet is the trust anchor, not the SSH
    # host key — capture it but don't reject a change (tailscaled may rotate it).
    enforce_pin = server.auth_method not in ("tailscale", "local")
    # A pin that EXISTS but cannot be decrypted is not "no pin". EncryptedString answers "" for
    # both, and _PinPolicy reads "" as first contact: it accepts whatever key is presented and
    # _persist_host_key then overwrites the stored pin with it. So a rotated or restored cred_key
    # silently turned the one control that detects a man-in-the-middle into a control that trusts
    # one and remembers it. Refuse instead, and say which of the two it is. Before a client exists,
    # so there is nothing to close.
    from panel.db.models import UnreadableSecret
    if enforce_pin and isinstance(server.host_key, UnreadableSecret):
        raise HostKeyMismatch(
            'The stored SSH host key for %s cannot be decrypted on this host, so it cannot be '
            'checked against the key this server is presenting. That usually means data/cred_key '
            'was replaced or restored from elsewhere. Refusing to connect rather than trusting an '
            'unverified key — click "Re-trust host key" on the server page if you are certain this '
            'is the right server.' % getattr(server, "name", "this server"))
    policy = _PinPolicy(expected=(server.host_key or ""), reject_on_change=enforce_pin)
    client = paramiko.SSHClient()
    try:
        client.set_missing_host_key_policy(policy)
        _connect_client(client, server)
        # First successful contact with a direct-SSH host → pin the key we just saw.
        if policy.captured and enforce_pin:
            _pin_first_contact(server, policy.captured)
    except BaseException:
        # BaseException, not Exception: an eventlet Timeout or a killed green thread leaves the
        # same thread and socket behind. Closed, then re-raised as it came.
        _close_quietly(client)
        raise
    return client


def _drop_pooled_client(client):
    """Take `client` out of the pool and close it, when the pool holds it. Returns whether it did.

    For a client whose remote left an exec request unanswered for exec_bounded's whole bound. Its
    transport still reads as active — the 30 s keepalive asks for no reply — so
    _live_pooled_client went on handing it out, and every later command on the host waited the
    bound again: about five commands per server in a backup sweep, 300 s each, under the lock
    every backup on every host shares. Dropped, the next command reconnects, or fails fast on a
    host that is down. The other commands on it are as stuck: an sshd that does not answer one
    request on a connection is not serving that connection. The pool's own clients only: an
    entry already replaced is not this client and is left alone, and a client a caller owns
    (pooled=False) is the caller's to close.
    """
    with _conn_lock:
        keys = [k for k, c in _connections.items() if c is client]
        for key in keys:
            del _connections[key]
        for rid in [r for r, k in _remote_conn_keys.items() if k in keys]:
            del _remote_conn_keys[rid]
    if keys:
        _close_quietly(client)
    return bool(keys)


def _close_quietly(client):
    """Close an SSH client; a close that fails (its transport already torn down) is only logged."""
    try:
        client.close()
    except Exception:  # nosec B110
        _log.debug("closing an SSH client failed", exc_info=True)


def _live_pooled_client(key, force_new):
    """The pool's client for `key` when it is still alive, else None — a dead one is dropped.

    Always None under force_new, which leaves the pooled entry for _pool_client to replace.

    The probe (send_ignore) runs OUTSIDE _conn_lock. It is network I/O on one host's connection:
    paramiko holds a user message while a key re-exchange is in progress, for up to 30 s
    (clear_to_send_timeout), and a remote that starts one and never finishes held the lock every
    host's connection takes for that long, on each call (OWASP Denial of Service Cheat Sheet: one
    client's slowness must not hold a resource every other request needs). Only that host's own
    callers wait on it now. The entry is dropped only while it still holds the client probed, so a
    replacement another caller pooled meanwhile is kept.
    """
    if force_new:
        return None
    with _conn_lock:
        conn = _connections.get(key)
    if conn is None:
        return None
    try:
        transport = conn.get_transport()
        if transport and transport.is_active():
            transport.send_ignore()
            return conn
    except Exception:  # nosec B110
        _log.debug("probing a possibly-dead cached client → reconnect below", exc_info=True)
    with _conn_lock:
        if _connections.get(key) is conn:
            del _connections[key]
    _close_quietly(conn)
    return None


def _connect_client(client, server):
    """Connect `client` with the server's own auth method; a failure raises ConnectionError.

    HostKeyMismatch is the exception: it surfaces as itself, so its clear "host key changed"
    message reaches the operator unwrapped.
    """
    timeout = _ssh_connect_timeout()
    cred = decrypt_secret(server.auth_credential)  # stored encrypted at rest
    try:
        _connect_by_auth_method(client, server, cred, timeout)
    except HostKeyMismatch:
        raise   # surface the clear "host key changed" message unwrapped
    except paramiko.AuthenticationException:
        raise ConnectionError("SSH authentication failed. Check credentials.")
    except socket.timeout:
        raise ConnectionError(f"Connection to {server.host}:{server.port} timed out.")
    except socket.gaierror:
        raise ConnectionError(f"Cannot resolve hostname: {server.host}")
    except OSError as e:   # a key file's error repeats the "path" (key text, once): validation.oserror_text
        raise ConnectionError("SSH connection failed: " + oserror_text(e)) from None
    except Exception as e:
        raise ConnectionError(f"SSH connection failed: {e}")


def _connect_by_auth_method(client, server, cred, timeout):
    """client.connect() for a password, Tailscale or key login — whichever the server row uses."""
    if server.auth_method == "password":
        if not cred:
            # A password remote with no usable password must FAIL here, not fall through to the key
            # branch below and sign in with the panel account's own ~/.ssh/id_rsa — a different
            # credential, on a host the operator authorised only a password for. decrypt_secret()
            # answers "" both for "nothing stored" and for "stored but not decryptable" (a restored
            # backup under a different cred_key), so this was also how that failure stayed hidden:
            # the host went on answering on the panel's key. hosts._ssh_test_login already refused
            # this for the Test button; the connection every other operation uses did not.
            raise ConnectionError("No usable SSH password is stored for %s. If the panel was "
                                  "restored from a backup, its credential key may not match."
                                  % getattr(server, "host", "this host"))
        client.connect(
            canonical_host(server.host),
            port=server.port or 22,
            username=server.username,
            password=cred,
            timeout=timeout,
            allow_agent=False,
            look_for_keys=False,
        )
    elif server.auth_method == "tailscale":
        # Tailscale SSH — use the hostname as-is (Tailscale resolves it),
        # connect via the SSH agent (the Tailscale SSH agent handles auth)
        client.connect(
            _tailscale_connect_host(server),
            port=server.port or 22,
            username=server.username,
            timeout=timeout,
            allow_agent=True,
            look_for_keys=True,
        )
    else:
        client.connect(
            canonical_host(server.host),
            port=server.port or 22,
            username=server.username,
            timeout=timeout,
            **key_login_kwargs(cred),
        )


def key_login_kwargs(cred):
    """paramiko connect() keywords for a KEY login with stored credential `cred` (a key path).

    paramiko's defaults are allow_agent=True and look_for_keys=True, so a key login used to try,
    after the named file, any agent the panel process could reach and every ~/.ssh/id_* the panel
    account holds: a mistyped or stale path still signed in, with some other key, and nothing said
    which. A NAMED key is now the only key offered. A blank path keeps its documented meaning — the
    panel account's own keys — which is the one case where looking in ~/.ssh is what was asked for;
    the agent is never consulted (the panel runs as a service, and an agent that happens to be
    reachable is not a credential anybody configured for this host).
    """
    if checked_key_path(cred):   # key text pasted for a path raises KeyTextNotPath (validation)
        return {"key_filename": cred, "allow_agent": False, "look_for_keys": False}
    return {"key_filename": os.path.expanduser("~/.ssh/id_rsa"), "allow_agent": False,
            "look_for_keys": True}


def _r20a_magicdns_host(host):
    """`host` qualified with this panel's tailnet MagicDNS suffix when it is a bare node name.

    A bare name is one with no "." AND no ":". The old test was `"." not in host and not
    host.startswith("100.")`: every IPv4 literal already holds a ".", so the "100." half never
    mattered, and the one address class it was meant to skip, an IPv6 literal (a node's
    fd7a:115c:a1e0:: tailnet address, as the admin console lists it), has no "." and got the
    suffix glued on: `fd7a:115c:a1e0::1.tail1234.ts.net`, which no resolver answers, so every
    command, the Test button and the web terminal failed. A hostname never contains ":", so that
    one character covers bracketed and zone-id forms too. One helper for both transports, so the
    paramiko and ssh-CLI paths cannot drift apart again. May raise (the tailscale CLI read).

    An address comes back canonical and WITHOUT brackets (validation.canonical_host): `[fd7a::1]`
    was dialled as typed, and neither ssh nor paramiko resolves a bracketed host. Rows are stored
    canonical now; this covers one read before data migration 2 has run.
    """
    host = canonical_host(host)
    if "." in host or ":" in host:
        return host
    from panel.ops import tailscale_integration as ts
    # The tailnet's own suffix: the part of this node's MagicDNS name after its first label (ts.net,
    # or a self-hosted control server's base domain), else the status's suffix. With none known the
    # bare name is dialled as it is, for the host's resolver; it used to get ".ts.net" glued on,
    # a name that is no tailnet's.
    info = ts.get_tailscale_info()
    dns = getattr(info, "dns_name", "") or ""
    suffix = dns.split(".", 1)[1] if "." in dns else ts.tailnet_suffix(info)
    return f"{host}.{suffix}" if suffix else host


def _tailscale_connect_host(server):
    """The host paramiko dials for a Tailscale remote: its name, qualified via MagicDNS if plain."""
    return _r20a_magicdns_host(server.host)


def _keep_warm(client):
    """Turn on paramiko's keepalive for `client` (best-effort).

    Keep the pooled connection warm: a periodic keepalive stops the server/NAT silently dropping
    it while idle, so the next command reuses this connection instead of paying a fresh handshake.
    Also lets paramiko notice a dead peer promptly.
    """
    try:
        _tr = client.get_transport()
        if _tr:
            _tr.set_keepalive(30)
    except Exception:  # nosec B110
        _log.debug("set_keepalive failed (non-fatal)", exc_info=True)


def _pool_client(server, key, client, force_new):
    """Put a freshly connected `client` in the pool under `key` and return the pool's client."""
    with _conn_lock:
        existing = _connections.get(key)
        if existing is not None and not force_new:
            # Another green thread finished connecting to the same host while we were busy
            # doing our own (yielding) network I/O. Keep theirs and close ours so the extra
            # client doesn't leak a socket/transport thread.
            _close_quietly(client)
            if getattr(server, "id", None) is not None:
                _remote_conn_keys[server.id] = key   # this row is holding THEIR client now
            return existing
        _connections[key] = client
        if getattr(server, "id", None) is not None:
            _remote_conn_keys[server.id] = key

    return client


def _pin_first_contact(server, keystr):
    """Store the key a first contact saw; raise ConnectionError when it cannot be stored.

    Refused rather than used: an unstored pin makes the next fresh connection first contact again,
    accepting any key, so the pin has to land before the connection is handed out. `is False`, not
    falsiness — a stand-in for _persist_host_key that answers nothing has not said it failed. The
    client is closed by _open_client, which closes it on every failure, this one included.
    """
    if _persist_host_key(server, keystr) is not False:
        return
    raise ConnectionError(
        "Connected to %s, but the panel could not store its SSH host key, so it will not use a "
        "connection it could not check next time. Nothing was run. Try again; if this keeps "
        "happening, check that the panel's database can be written."
        % getattr(server, "name", "this server"))


# The Flask app, for storing a pin from a thread that has no app context. Registered by create_app
# (register_pin_app); None only where no app was ever built, and then a pin cannot be stored.
_pin_app = None


def register_pin_app(app):
    """Let _persist_host_key reach the database from any thread. create_app calls it once."""
    global _pin_app
    _pin_app = app


def _persist_host_key(server, keystr):
    """Store `keystr` as the pinned host key on `server`'s row. True when it is stored, else False.

    This must work from ANY thread, because most first contacts happen on one with no app
    context: the monitor's host probes, the player poll and metric sampler, /api/servers' port
    scan, the backup list and the OS-update check all connect from ThreadPoolExecutor workers. It
    used to do `server.host_key = keystr; db.session.commit()`, which raised outside an app
    context and was swallowed, so a host whose first contact came from a worker stayed unpinned
    while its pooled client lived, and every fresh connection after it — a TCP reset forces one —
    was first contact again and accepted whatever key was presented.

    So the row is loaded and written in a session this function owns: the caller's own when there
    is an app context, else a fresh context on the registered app. A worker's new session does not
    hold the caller's `server` object, so writing through `server` itself would commit nothing.
    When the row written is not `server`, the key is set on `server` as its COMMITTED value: the
    caller sees the pin, and its session is not left dirty with a write it would autoflush later.

    The write never waits for SQLite's write lock: when another write holds it, the pin is not
    stored and the connection is refused. See _pinlock_take.
    """
    from contextlib import nullcontext
    from flask import has_app_context
    if getattr(server, "id", None) is None:
        return False                       # no row to store it on
    if has_app_context():
        ctx = nullcontext()
    elif _pin_app is not None:
        ctx = _pin_app.app_context()
    else:
        _log.warning("host-key pin: no app to store it with; not pinning %s",
                     getattr(server, "name", "a host"))
        return False
    try:
        with ctx:
            row = _pinlock_write_row(server, keystr)
    except Exception:
        _log.warning("host-key pin: could not store the key for %s",
                     getattr(server, "name", "a host"), exc_info=True)
        return False
    if row is None:
        return False
    if row is not server:
        _mirror_pin(server, keystr)
    return True


def _pinlock_write_row(server, keystr):
    """Store `keystr` on `server`'s row in this context's session: the row written, else None.

    None when the row is gone (the host was deleted mid-connect), when it is not the row `server`
    connected with (_pin_row_matches), and when another connection holds the write lock at this
    moment (_pinlock_take never waits for it). Any failure rolls the session back and raises.

    The row is read and checked under no_autoflush, so that when this call began the transaction
    and then declines to write, the transaction holds nothing but reads and is ended at once: a
    caller's session must not be left holding the write lock over a pin that was never written.
    Only a transaction this call began is ended. When the caller's own writes already held the lock
    (began is False), ending it at the DBAPI level would throw away the rows the caller has flushed
    while its session still counts them as written, so its commit would store nothing and raise
    nothing.
    """
    from panel.db.models import RemoteServer, db
    sess = db.session()
    try:
        began = _pinlock_take(sess)
        if began is None:
            _log.warning("host-key pin: another write holds the database; not pinning %s, and "
                         "refusing this connection (the next one tries again)",
                         getattr(server, "name", "a host"))
            return None
        with sess.no_autoflush:
            row = sess.get(RemoteServer, server.id)
            usable = row is not None and _pin_row_matches(row, server, keystr)
        if not usable:
            if began:
                sess.connection().connection.dbapi_connection.rollback()
            return None
        row.host_key = keystr
        sess.commit()
        return row
    except Exception:
        sess.rollback()
        raise


def _pinlock_take(sess):
    """Take SQLite's write lock on `sess`'s connection now or not at all, and never wait for it.

    True when this call began the write transaction, False when the connection was already in one
    (its own writes hold the lock, so there is nothing to take), None when another connection
    holds it.

    Why never wait. SQLite waits out a lock in C: its busy handler sleeps in the calling OS
    thread, and under eventlet every green thread shares that one, so a pin that waited there
    stopped the whole hub (the console, every request, and whoever held the lock) for the busy
    timeout, 15 s. When the holder was a green thread (another request, a background loop, the
    pool's caller), it could not commit during that wait, and the pin failed at the end of it
    anyway. Waiting with green sleeps instead is no better. It lets the other green threads run,
    and any of them that writes meanwhile meets the same lock and waits for it in C. When the
    holder is a request waiting on this pin's pool worker, it cannot commit until the pin gives
    up, so that other write stopped the hub for its own full busy timeout and then failed.
    Measured: the longest hub gap was the whole busy timeout both ways. So the busy timeout is 0
    for this one attempt, and it is put back before anything else uses the connection. A pin that
    cannot be written at once refuses the connection, as a pin that cannot be written at all
    always has (_pin_first_contact). The host stays unpinned, so its next connection is first
    contact again, and tries again.
    """
    raw = sess.connection().connection.dbapi_connection
    if getattr(raw, "in_transaction", True):
        return False
    budget_ms = int(raw.execute("PRAGMA busy_timeout").fetchone()[0])
    raw.execute("PRAGMA busy_timeout = 0")
    try:
        raw.execute("BEGIN IMMEDIATE")
    except sqlite3.OperationalError as exc:
        if "database is locked" not in str(exc):
            raise
        return None
    finally:
        raw.execute("PRAGMA busy_timeout = %d" % budget_ms)
    return True


def _pin_row_matches(row, server, keystr):
    """Whether the row loaded by `server`'s id may take the key `server`'s connection just met.

    The row is loaded by id, and SQLite hands a deleted row's id to the next row created. A
    connection whose host was deleted while its handshake was held — by the far side, which the
    far side controls — would otherwise pin THAT box's key onto whichever host took the id, and
    the panel would then trust it at the new host's address. So the row must still be the one the
    caller connected with (the same created_at, when the caller's copy has it loaded) and name
    the same endpoint, and it must hold no other pin: first contact is the only time a pin is
    written, and two first contacts that met different keys have met a man in the middle.
    """
    from sqlalchemy import inspect as _sa_inspect
    try:
        seen = _sa_inspect(server).dict        # loaded attributes only: never a lazy load
    except Exception:
        seen = getattr(server, "__dict__", {}) or {}
    created = seen.get("created_at")
    if created is not None and row.created_at != created:
        return False
    if (row.host, row.port) != (seen.get("host", row.host), seen.get("port", row.port)):
        return False
    from panel.db.models import UnreadableSecret
    current = row.host_key
    if isinstance(current, UnreadableSecret):
        return False            # an empty str that IS a pin, just one this key cannot read
    return not current or current == keystr


def _mirror_pin(server, keystr):
    """Show a pin stored through another session on the caller's `server`, without dirtying it."""
    try:
        from sqlalchemy.orm.attributes import set_committed_value
        set_committed_value(server, "host_key", keystr)
    except Exception:
        # Not a mapped object (a caller's stand-in): a plain attribute is all there is.
        try:
            server.host_key = keystr
        except Exception:
            _log.debug("host-key pin: stored, but the caller's object refused it", exc_info=True)


def close_connection(server):
    """Close and remove a cached connection. No-op for local servers."""
    if is_local_server(server):
        return
    _close_key(_conn_key(server.username, server.host, server.port))


def _resolve_ts_host(server):
    """Resolve a Tailscale remote's hostname (MagicDNS if a bare name)."""
    try:
        return _r20a_magicdns_host(server.host)
    except Exception:
        _log.debug("_resolve_ts_host: ignored non-fatal error", exc_info=True)
    return canonical_host(server.host)


# Connection-multiplexing socket dir for the ssh-CLI path (Tailscale remotes). Per-uid so the
# sockets aren't shared across users. The first command to a host opens a master connection that
# stays warm; follow-ups (polls, actions, navigating between pages) reuse it instead of re-handshaking.
_SSH_CM_DIR = os.path.join(tempfile.gettempdir(),
                           ".lgsm-ssh-cm-%d" % (os.getuid() if hasattr(os, "getuid") else 0))


def _cm_dir_is_ours(path):
    """Is the control-socket directory one only this account can reach?

    A real directory (not a symlink), owned by this uid, with no group or other permission bits.

    makedirs(exist_ok=True) accepts whatever is already at the path, and the path is a fixed name
    in world-writable /tmp: any local account (a game-server user) can create it first — after a
    reboot empties /tmp — and own it. ControlMaster=auto CONNECTS to an existing socket before it
    makes one, and the client does not check who is listening, so a socket planted there would be
    handed every command the panel sends that host (as root on most remotes) and could answer with
    whatever output it liked. Without the check ssh simply connects without multiplexing: slower,
    never wrong.
    """
    try:
        st = os.lstat(path)
    except OSError:
        return False
    ok = (stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid()
          and (st.st_mode & 0o077) == 0)
    if not ok:
        _log.warning("ssh multiplexing disabled: %s is not a private directory owned by this "
                     "account (mode %o, uid %d)", path, st.st_mode, st.st_uid)
    return ok


def _ssh_mux_opts():
    """SSH options that reuse one persistent connection per host.

    ControlMaster=auto falls back to a fresh connection automatically if the master died, so it's
    safe. Returns [] if the socket dir can't be created (then ssh just connects normally).

    ControlPersist=10m keeps the master warm well past the poll cadence AND across page
    navigations / short idle gaps, so you rarely pay for a fresh handshake. ServerAlive* pings keep
    that idle master from being dropped by a NAT/firewall and reap it promptly if the peer dies.
    """
    try:
        os.makedirs(_SSH_CM_DIR, mode=0o700, exist_ok=True)
    except OSError:
        return []
    if not _cm_dir_is_ours(_SSH_CM_DIR):
        return []
    return ["-o", "ControlMaster=auto",
            "-o", f"ControlPath={_SSH_CM_DIR}/%C",   # %C = short fixed-length hash of host/port/user
            "-o", "ControlPersist=10m",
            "-o", "ServerAliveInterval=20",
            "-o", "ServerAliveCountMax=3"]


# ── The destination of every system-ssh argv ──────────────────────────────────────────────────
# GHSA-hh39-76g3-wxcx, the same bug class one layer down. RemoteServer.username and .host are
# stored data, and four places hand them to the system ssh client as `<username>@<host>`: the
# Tailscale transport below, the backup download (cron.stream_game_backup), the file download
# (files.stream_path) and the web terminal (terminal_session._ssh_argv). ssh reads ANY argument
# that begins with `-` as an option, so a username of `-oProxyCommand=<cmd>` ran <cmd> on the
# panel's host as the panel's account, before a connection was even attempted. The model's
# @validates forbids that on ASSIGNMENT; a row LOADED from the database — one written before the
# validator, a hand edit, a restored backup — is never checked.
#
# So each of those argvs gets its destination from here, and this REFUSES rather than quotes:
# there is no quoting inside an argv, only "is this an option or not". The login is held to the
# model's own shell-identifier rule (no leading dash, no '@', ≤ 64 chars) and the host to the
# route's hostname/IP rule (validation.HOST_RE, no leading dash). The `--` in SSH_DEST_SEP goes in
# front of it as well: ssh stops reading options there, which also keeps the REMOTE COMMAND after
# the destination from being read as one — without it, `ssh user@host -oProxyCommand=x` still runs
# x (measured on OpenSSH 10.5 with `ssh -G`).
class UnsafeSshDestination(ValueError):
    """A stored SSH login or host that must not be handed to the ssh client."""


SSH_DEST_SEP = "--"
SSH_DEST_REFUSED = ("", "invalid ssh login or host", -1)


def ssh_destination(user, host):
    """`user@host` for a system-ssh argv, or raise UnsafeSshDestination.

    Put SSH_DEST_SEP in the argv immediately before it.
    """
    if not (isinstance(user, str) and _SAFE_GAME_IDENT.match(user)):
        raise UnsafeSshDestination("invalid ssh login")
    if not (isinstance(host, str) and _HOST_RE.match(host)):
        raise UnsafeSshDestination("invalid ssh host")
    return f"{user}@{host}"


def _ssh_port_arg(server):
    """The `-p` value: an int, never stored text. Raises ValueError."""
    try:
        return str(int(getattr(server, "port", None) or 22))
    except OverflowError:
        # A port stored as REAL infinity: the ValueError every caller is written for, not an
        # OverflowError past their except.
        raise ValueError("not a port number") from None


def _run_via_ssh_cli(server, command, timeout=30, sudo=None, stdin_text=None):
    """Run a command over the system `ssh` binary — used for Tailscale SSH remotes.

    That is where auth happens at the tailscaled level (paramiko can't do it, but the ssh CLI,
    running from this tailnet node, can — exactly like PuTTY does). Uses connection
    multiplexing so back-to-back commands don't each pay a fresh SSH handshake.
    """
    use_sudo = sudo if sudo is not None else server.sudo_enabled
    # ROOT, not the remote's optional linuxgsm_user — see run_command for what that demotion did.
    remote_cmd = f"{_R20A_SUDO_C}sudo bash -c {_quote(command)}" if use_sudo else command
    host = _resolve_ts_host(server)
    try:
        ssh_cmd = [
            "ssh", "-T",
            "-o", "StrictHostKeyChecking=accept-new",
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=%d" % _ssh_connect_timeout(),
        ] + _ssh_mux_opts() + [
            "-p", _ssh_port_arg(server),
            SSH_DEST_SEP, ssh_destination(server.username, host), remote_cmd,
        ]
    except (TypeError, ValueError):
        # This transport answers a failure as a tuple and never raises (a timeout is
        # ("", "SSH command timed out", -1)): every caller reads the rc, and several run unattended.
        _log.warning("refusing an ssh command: the host's stored login, address or port is not "
                     "one ssh can be given safely")
        return SSH_DEST_REFUSED
    try:
        # errors="replace" like the other two transports — a game server's bytes are not
        # necessarily valid UTF-8, and a strict decode would blank the whole result (see _run_local).
        #
        # stdin=DEVNULL, like _POPEN_KW gives both local paths and files.py gives its own ssh argv.
        # capture_output= redirects stdout and stderr ONLY, and there is no `-n` in ssh_cmd, so the
        # child ssh inherited the panel's fd 0 and FORWARDED it to the remote session: every
        # command this transport runs was reading the panel's own stdin. Production survived it
        # only because the systemd unit sets StandardInput=null. Started from a shell, a tmux pane
        # or the dev runner — how it is run in development and after a manual restart — the
        # monitoring poller's ssh calls race to drain the operator's tty, and bytes typed there are
        # forwarded to the remote instead, where a LinuxGSM prompt happily accepts them as its
        # answer. A privileged child must never be handed the panel's input; see _POPEN_KW.
        #
        # Read through _collect_capped, not capture_output=: that buffered EVERYTHING the remote
        # wrote until the timeout, and a hostile Tailscale remote could answer a routine metrics
        # probe with gigabytes. The paramiko path's 8 MB ceiling applies here too now. The pipes
        # are binary and _decode_output does the lenient decode itself, which also sidesteps the
        # green Popen re-opening text pipes without the `errors=` it was given.
        # stdin_text is the one exception: a secret run_privileged keeps off the command line,
        # written to the pipe and then closed, so the remote still sees EOF.
        # nosemgrep - argv list, no shell; ssh_cmd is built here from validated parts
        p = subprocess.Popen(ssh_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,  # nosec B603
                             stdin=(subprocess.PIPE if stdin_text is not None
                                    else subprocess.DEVNULL))
        res = _collect_capped(p, timeout, kill=p.kill, threads=threading,
                              stdin_bytes=_stdin_bytes(stdin_text))
        if res is None:
            return "", "SSH command timed out", -1
        out, err, rc, truncated = res
        if truncated:
            _log.warning("ssh command output exceeded %d bytes and was truncated", _MAX_OUTPUT_BYTES)
        return _decode_command_output(out).strip(), _decode_command_output(err).strip(), rc
    except Exception:
        # Generic message only; the real error is logged, not returned (it can
        # reach API responses — CodeQL py/stack-trace-exposure).
        _log.debug("ssh command failed", exc_info=True)
        return "", "ssh command error", -1


# Paramiko's per-channel window is 2 MiB (DEFAULT_WINDOW_SIZE = 64 * 2**15). A command that
# writes more than that with nobody reading blocks in the remote's write() — so it never exits, so
# recv_exit_status(), which is `status_event.wait()` with NO timeout, never returns. The `timeout=`
# handed to exec_command sets the channel's recv timeout; it is not a deadline for the exit status,
# so nothing ends the wait. run_command used to call recv_exit_status BEFORE reading, which is
# precisely the ordering paramiko's own recv_exit_status docstring warns about, and the greenthread,
# its request, its DB session and the channel then leaked permanently.
#
# It is not only a hostile-host problem. Three ordinary things here clear 2 MiB: the cron tab's
# `journalctl SYSLOG_IDENTIFIER=CRON _UID=0 --since "-14 days"` (no -n, and the [-800:] slice happens after the whole
# thing is read), the security page's `zcat -f /var/log/fail2ban.log* | grep -E 'Ban|Found'` on a
# host under sustained SSH brute force, and a long update's `cat` of the full SteamCMD log.
#
# So drain both streams WHILE the command runs and take the exit status afterwards. Both halves
# matter: draining stdout to EOF first would deadlock the same way the moment stderr filled its own
# window.
#
# Deliberately NOT a new deadline. On this path `timeout` never bounded a command's DURATION —
# recv_exit_status blocked for as long as the command took — so imposing one now would newly fail
# long-running work that has always succeeded (an `apt full-upgrade` under a nominal 30s timeout).
# Past the byte cap the loop keeps reading and DISCARDS rather than stopping: continuing to read is
# what keeps the remote's flow control moving, and stopping would re-create the hang this fixes.
#
# What IS bounded is SILENCE. "No deadline" was right for a command that keeps making progress and
# wrong for one that never does: a remote that accepts the exec and then sends neither a byte nor
# an exit status (a compromised host, or one wedged by OOM or a fork bomb) held the loop below
# forever. Keepalives do not help, because the remote answers those. The monitor sweep iterates its
# probes with ex.map(), so ONE such host stalled monitoring and alerting for every host until a
# restart, and every request greenlet asking that host held a DB connection until the pool ran dry.
# So the drain gives up after _DRAIN_IDLE_FLOOR seconds (or the caller's own timeout, if longer)
# in which neither stream moved and no exit status arrived — the rc=-1 "timed out" answer the other
# two transports already give. A long command that is still talking is not affected; the callers
# that run long QUIET work (backups, installs, apt) already pass timeouts of 600-7200 s, and the
# local and Tailscale transports hold those same timeouts as WALL-CLOCK limits. A command whose
# output goes to a file is silent by construction, which is why run_as_game_user(tee_log=True)
# streams its log back while the action runs rather than `cat`ing it at the end.
_MAX_OUTPUT_BYTES = 8 * 1024 * 1024
_DRAIN_IDLE_FLOOR = 300

# The same idle limit for a STREAMED download over paramiko (the backup and file-browser
# downloads): a read that sees nothing for this long raises socket.timeout and ends the response.
# Those exec_command calls had no timeout at all, so a host that went quiet mid-download — the case
# the paragraph above describes — held the request's green thread and its channel for good.
STREAM_IDLE_TIMEOUT = _DRAIN_IDLE_FLOOR
# How long to wait for the exit status once the stream has hit EOF. sshd sends it with the close,
# so this is only ever reached by a host that dropped between the two.
_STREAM_STATUS_WAIT = 30


class StreamFailed(IOError):
    """A streamed download's reader exited non-zero: what was sent is not the whole file.

    Raised from INSIDE a response generator, after the headers have gone, on purpose: the WSGI
    server then drops the connection mid-body, and the browser reports a failed download. Ending
    the generator quietly instead is how a truncated file used to be saved under a 200.
    """


# For a download read by the system ssh client: ssh gives up on a host that stops answering after a minute.
# ConnectTimeout covers the dial only, so a host that lost power mid-download held its request, its green
# thread and its ssh for the kernel's TCP keepalive, about two hours; STREAM_IDLE_TIMEOUT is paramiko's.
STREAM_ALIVE_OPTS = ("-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=4")
# How long a download's reader gets to end by itself once its output is closed, and again after SIGTERM.
_REAP_GRACE = 10


def reap_reader(p):
    """Close a download reader's stdout and reap it, ending it when it does not end by itself. -> its exit status."""
    try:
        p.stdout.close()
    except Exception:  # nosec B110 - the pipe is already closed when the child exited
        pass           # first; closing it twice is the normal path, not a failure.
    for end in ("terminate", "kill"):
        try:
            return p.wait(timeout=_REAP_GRACE)
        except (_real_subprocess.TimeoutExpired, subprocess.TimeoutExpired):
            try:
                getattr(p, end)()
            except OSError:
                _log.debug("could not end a download's reader", exc_info=True)
    try:
        return p.wait(timeout=_REAP_GRACE)
    except (_real_subprocess.TimeoutExpired, subprocess.TimeoutExpired):
        _log.warning("a download's reader did not end")
        return None


def stream_channel(out, chunk, what, ok=(0,)):
    """Yield `out` (a paramiko exec_command stdout) in `chunk` blocks, then check the exit status.

    The channel is closed however the stream ends — at EOF, on a read timeout, or when the consumer
    stops early (a download the browser cancelled, or stream_path's size cap) — which the loops
    this replaced never did: every download left its channel open on the pooled transport. At EOF
    an exit status outside `ok` (or none at all) raises StreamFailed (see there).
    """
    chan = out.channel
    rc, at_eof = None, False
    try:
        while True:
            b = out.read(chunk)
            if not b:
                at_eof = True
                break
            yield b
        if chan.status_event.wait(_STREAM_STATUS_WAIT):
            rc = chan.exit_status
    finally:
        try:
            chan.close()
        except Exception:  # nosec B110
            _log.debug("%s: closing the channel failed", what, exc_info=True)
    if at_eof and rc not in ok:
        _log.warning("%s: the remote reader exited %s — aborting the download", what, rc)
        raise StreamFailed("%s failed (exit %s)" % (what, rc))


def exec_bounded(client, command, timeout, limit):
    """client.exec_command(command, timeout=timeout), with the wait for the exec reply bounded.

    Returns (stdin, stdout, stderr) as exec_command does. Raises paramiko.SSHException when the
    remote has not answered the exec request after `limit` seconds.

    paramiko's exec_command applies `timeout` to opening the session and to the channel's reads,
    and to nothing else: Channel.exec_command then waits for the server's reply to the exec
    request with `self.event.wait()`, which has NO timeout (paramiko 5.0.0, channel.py). So a
    direct-SSH remote that opens the channel and never answers the exec — a wedged sshd, or a
    hostile one — held its caller for ever; the drain's silence bound below never started. The
    caller that showed it holds the GLOBAL backup lock across a sweep: one such host stopped every
    scheduled and queued backup on every host until the panel restarted, with no audit row and no
    alert. Closing the channel wakes that wait (Channel._set_closed sets the event, and
    exec_command raises "Channel closed"), so a watchdog closes it once `limit` passes unanswered.

    `limit` for run_command is _DRAIN_IDLE_FLOOR, the silence bound the drain applies too, and
    NOT the caller's timeout when that is longer: the replies to the channel open and to the exec
    request come before the command runs, so a backup's 3600 s is no reason to wait an hour for
    either. The open keeps the caller's timeout when it is SHORTER, as exec_command gave it. Nothing
    that answers today is cut off: a reply slower than five minutes is a remote not answering.

    A client that is not a paramiko SSHClient (the suites' stand-ins) answers through its own
    exec_command.

    When the bound passes, the client is also dropped from the pool (_drop_pooled_client): its
    transport still reads as active, so every later command on that host was handed the same
    wedged client and waited the whole bound again.
    """
    if not isinstance(client, paramiko.SSHClient):
        return client.exec_command(command, timeout=timeout)  # nosec B601  # nosemgrep
    try:
        chan = client.get_transport().open_session(timeout=min(timeout or limit, limit))
    except Exception as e:
        # No exec request has gone out: the pooled transport is gone (get_transport() is None) or
        # the session was refused (sshd's MaxSessions reached by concurrent channels). Marked so
        # _run_via_paramiko does not report the command as started — a reboot "sent" this way
        # was waited on for a boot that never came, instead of rolled back at once.
        e.exec_not_sent = True
        raise
    answered = threading.Event()

    def _watchdog():
        if answered.wait(limit):
            return
        _log.warning("the remote did not answer an exec request in %ds; closing the channel "
                     "and dropping the pooled connection", int(limit))
        try:
            chan.close()
        except Exception:
            _log.debug("could not close an unanswered exec channel", exc_info=True)
        _drop_pooled_client(client)

    threading.Thread(target=_watchdog, name="ssh-exec-watchdog", daemon=True).start()
    try:
        chan.settimeout(timeout)
        # nosec B601 - `command` is the caller's, assembled from _quote()d parts (see the callers).
        chan.exec_command(command)  # nosec B601  # nosemgrep
    finally:
        answered.set()
    return chan.makefile_stdin("wb", -1), chan.makefile("r", -1), chan.makefile_stderr("r", -1)


def _drain_exec(chan, max_bytes=_MAX_OUTPUT_BYTES, idle_limit=None):
    """Read stdout+stderr to EOF, then the exit status. Returns (out, err, rc, truncated).

    `idle_limit` (seconds): give up when neither stream has moved and no exit status has arrived
    for that long — close the channel and answer rc -1. None waits as long as the remote keeps the
    channel open, which is what the loop did before it had a bound.
    """
    out, err = bytearray(), bytearray()
    state = {"truncated": False}
    chan.settimeout(0.0)          # non-blocking; we poll and yield rather than block on one stream
    last_moved = time.monotonic()
    while True:
        state["moved"] = False
        try:
            _drain_ready(chan.recv_ready, chan.recv, out, max_bytes, state)
            _drain_ready(chan.recv_stderr_ready, chan.recv_stderr, err, max_bytes, state)
        except (socket.timeout, OSError):
            pass                  # raced recv_ready(); the loop re-checks
        if state["moved"]:
            last_moved = time.monotonic()
            continue
        if chan.exit_status_ready() and not chan.recv_ready() and not chan.recv_stderr_ready():
            break
        if idle_limit is not None and time.monotonic() - last_moved > idle_limit:
            return _drain_gave_up(chan, out, err, idle_limit, state["truncated"])
        time.sleep(0.01)          # eventlet-patched, so this yields rather than burning the worker
    return bytes(out), bytes(err), chan.recv_exit_status(), state["truncated"]


def _drain_ready(ready, recv, buf, max_bytes, state):
    """Read one stream of an exec channel into `buf` for as long as `ready()` says it has data.

    Sets state["moved"] on any bytes and state["truncated"] once `buf` is full (the rest is read
    and discarded), each as it happens — so a recv that raises part-way, which the caller catches,
    still leaves what this pass had already seen.
    """
    while ready():
        b = recv(65536)
        if not b:
            break
        state["moved"] = True
        if len(buf) < max_bytes:
            buf += b[:max_bytes - len(buf)]
        else:
            state["truncated"] = True


def _drain_gave_up(chan, out, err, idle_limit, truncated):
    """Close a channel that went silent for `idle_limit` seconds; the rc -1 "timed out" answer."""
    try:
        chan.close()
    except Exception:
        _log.debug("could not close a silent exec channel", exc_info=True)
    _log.warning("remote command sent nothing and no exit status for %ds; gave up",
                 int(idle_limit))
    msg = b"command timed out: no output and no exit status for %ds" % int(idle_limit)
    return bytes(out), (bytes(err) + b"\n" + msg).lstrip(), -1, truncated


def run_command(server, command, timeout=30, sudo=None, stdin_text=None):
    """Run a command on the remote server via SSH, or locally if it's the local machine.

    Returns (stdout, stderr, exit_code). `stdin_text`, when given, is written to the command's
    stdin and then closed — how run_privileged sends a secret that must not be in `command`.
    """
    _stdin_kw = {"stdin_text": stdin_text} if stdin_text is not None else {}
    if is_local_server(server):
        # NO IMPLICIT ESCALATION on the panel's own host. `sudo` defaulted to server.sudo_enabled,
        # and the local host row is created with sudo_enabled=True (panel/routes/host_local.py,
        # panel/routes/remotes.py) — so every caller that did not pass `sudo=` sent its command as
        # `sudo bash -c '<cmd>'`. About twenty of them need no privilege whatsoever: the dashboard
        # port scan, disk and load, uptime, /etc/os-release, `id`, `tailscale status`. Measured on
        # a test host with this code, as the panel user:
        #     run_command(local, "echo ok")     -> sudo: a password is required
        #     run_command(local, "ss -H -lntu") -> sudo: a password is required
        # so under the narrow grant the dashboard, the host cards and the console all failed, and
        # under the wide grant they were quietly running as root to read /proc.
        #
        # sudo_enabled still means what it says for a REMOTE host, which is the only place it was
        # ever a useful default: there it records whether the operator's account can escalate at
        # all. Locally the privileged path is run_privileged() and the helper — that is the entire
        # point of the verb table — so an escalation here has to be asked for explicitly.
        #
        # The reads that genuinely need more than the panel user were converted FIRST, in the same
        # change: the console log reads go through read_as_game_user (a 0750 home), and the cron
        # restart flags through the restart-flags verb. Flipping this default without them would
        # have broken the console on every host with the wide grant, where it works today.
        return _run_local(command, timeout=timeout, sudo=bool(sudo), **_stdin_kw)

    # Tailscale SSH is not doable with paramiko (auth is handled by tailscaled),
    # so use the system ssh client for those remotes.
    if server.auth_method == "tailscale":
        return _run_via_ssh_cli(server, command, timeout=timeout, sudo=sudo, **_stdin_kw)
    return _run_via_paramiko(server, command, timeout, sudo, stdin_text)


def _run_via_paramiko(server, command, timeout, sudo, stdin_text):
    """run_command's transport for a direct-SSH remote: one exec on the pooled paramiko client."""
    client = get_connection(server)
    use_sudo = sudo if sudo is not None else server.sudo_enabled

    # sudo=True means ROOT. It used to mean "sudo -u <the remote's linuxgsm_user> when that
    # optional field is set", which silently demoted every privileged operation this module has:
    # ufw, apt, fail2ban, the sshd hardening and its drop-in write, the node-tools cron, and the
    # whole VPS bootstrap — which still reported "VPS bootstrap complete". Nothing else in the
    # codebase reads that field: game operations build their own `sudo -u <GameServer.username>`
    # and pass sudo=False, so the demotion was its only surviving effect, on a form the Add Remote
    # page invited the operator to fill in.
    full_cmd = f"{_R20A_SUDO_C}sudo bash -c {_quote(command)}" if use_sudo else command
    # How long the remote may stay silent while the command runs (_drain_exec).
    silence = max(timeout or 0, _DRAIN_IDLE_FLOOR)

    stdout = None
    try:
        # full_cmd is assembled HERE from _quote()d components; there is no interpolation of
        # caller text into it that has not been through _quote first.
        stdin, stdout, _stderr = exec_bounded(client, full_cmd, timeout, _DRAIN_IDLE_FLOOR)
        # EOF on the remote's fd 0, immediately. `stdin` was bound and thrown away: nothing was
        # ever written to it and it was never closed, so the remote process's stdin was an open SSH
        # channel that receives nothing and never ends. Any command that READS stdin — a LinuxGSM
        # action that prompts, run with no `answers` — blocked there forever, and nothing bounded
        # it: _drain_exec's `settimeout(0.0)` replaces the channel timeout exec_command just set,
        # and its only exit is exit_status_ready(), so the `timeout=` all 65 call sites pass bounds
        # this transport not at all. The greenlet, its request, its DB session and the channel then
        # leaked for the life of the process. This is the stdin=DEVNULL property the local
        # transport has from _POPEN_KW, and the same shutdown_write files.py:911 already sends —
        # and it is what the "deliberately no deadline" note above _drain_exec rests on.
        # A secret from run_privileged goes down the channel first; the EOF still follows.
        write_channel_stdin(stdin, stdin_text)
        try:
            stdin.channel.shutdown_write()
        except Exception:
            _log.debug("could not shut down the exec channel's stdin", exc_info=True)
        out_b, err_b, exit_code, truncated = _drain_exec(
            stdout.channel, idle_limit=silence)
        out = out_b.decode("utf-8", errors="replace")
        err = err_b.decode("utf-8", errors="replace")
        if truncated:
            _log.warning("remote command output exceeded %d bytes and was truncated",
                         _MAX_OUTPUT_BYTES)
        return out.strip(), err.strip(), exit_code
    except Exception as e:
        _r19a_close_exec(stdout)
        failed = ConnectionError(f"Command failed: {e}")
        # Marked, not a subclass (callers and messages name the type): the connection was open and
        # the exec under way, so a reboot sent this way is one in progress, not a refusal — which
        # host_reboot.send_reboot has to tell from a connection that never opened. Not when the
        # failure came before the exec request (exec_bounded marks those exec_not_sent).
        failed.command_started = not getattr(e, "exec_not_sent", False)
        raise failed




def _r19a_close_exec(stdout):
    """Close a failed exec's channel.

    Only _drain_exec's give-up closed it: a secret's stdin write that raised, or a read error inside
    the drain, left the channel open on the pooled transport until that transport closed — one more
    of sshd's MaxSessions held per failure.
    """
    chan = getattr(stdout, "channel", None)
    if chan is None:
        return
    try:
        chan.close()
    except Exception:  # noqa: BLE001 - the command already failed; this is cleanup only
        _log.debug("could not close a failed exec channel", exc_info=True)


def _quote(s):
    """Shell-quote a string for safe use in remote commands.

    `shlex.quote` rather than the hand-rolled `'` + escape this used to be. The two produce
    equivalent shell words — shlex leaves a string that needs no quoting unquoted, and quotes the
    rest identically — but this is the STANDARD LIBRARY's implementation of the one thing every
    command in this module depends on being right, and static analysis recognises it as a
    sanitiser where it cannot know anything about a local function that returns an f-string.
    """
    return shlex.quote(s)


# The LinuxGSM config files, in the order linuxgsm.sh sources them: each is read over the one before,
# so the LAST assignment of a setting wins. `{inst}` is the instance (script) name.
LGSM_CFG_ORDER = ("_default.cfg", "common.cfg", "secrets-common.cfg", "{inst}.cfg",
                  "secrets-{inst}.cfg")
# The most of any one of them the discovery scan reads: a LinuxGSM config is a few KB. The helper's
# form of the scan reads the same.
LGSM_CFG_READ_MAX = 1 << 20


def _discover_scan_script(home="/home"):
    """The one-shot discovery scan as a POSIX-sh script, over the accounts under `home`.

    For each instance it prints `FOUND|user|instance|port|backups|mods|cronlines|autostart`, and
    counts what already exists — LinuxGSM backups (~/lgsm/backup), installed mods
    (~/lgsm/mods/installed-mods.txt), the user's cron lines, and whether an @reboot autostart is set
    — so the preview shows the full picture and import can adopt the autostart state. The crontab
    is read once per user. Variables are quoted; the only inputs are on-host filenames (users /
    LinuxGSM dirs), never anything panel-supplied. `home` is a parameter only so a test can run
    this very text over fixture accounts.

    THE PORT. Only the port LinuxGSM's own config hands the game, else 0. The files are read in
    linuxgsm.sh's order (LGSM_CFG_ORDER, the secrets files included) and the LAST `port=` wins, as
    it does when bash sources them. And the value counts only when the start line in effect passes
    `${port}`: 46 of the 140 games LinuxGSM lists keep their port in the game's own config instead
    — Minecraft in server.properties, Teamspeak in its .ini, 7 Days to Die in its .xml — and either
    have no `port=` at all or (San Andreas MP) one the game never sees. This used to grep the first
    `port=` it met in three of the files, so those games came back as 0 and the import stored 27015
    for them: on the test box, Garry's Mod's port, which made an imported Minecraft server read as
    up whenever Garry's Mod was.

    WHAT IT READS of those files, as root on a remote: only a regular file that is not a symlink,
    at most LGSM_CFG_READ_MAX bytes of it, and only its `port=` and `startparameters=` lines are
    kept. The game account owns that directory and can put anything there. Holding all five files
    whole in a shell variable took 1.3 GB for a 256 MB common.cfg, and a FIFO, or a symlink to
    /dev/urandom, at secrets-common.cfg (which the scan never used to read) ran root's shell until
    the 45 s timeout — and a scan that times out finds nothing, for every account on the host.
    The test and the read are two steps, so a file swapped for a FIFO between them still blocked
    root's `head` in open(): each read is bounded by `timeout` where the host has it (coreutils).
    ~/lgsm/mods/installed-mods.txt is the account's too and is read the same way: a plain
    `grep -c .` of it hung root's scan on a FIFO, read /dev/zero through a link until memory ran
    out, and through a link to any root-readable file answered that file's line count.
    """
    cfgs = " ".join('"%s"' % f.format(inst="$g") for f in LGSM_CFG_ORDER)
    return (
        "h=%s; " % _quote(home.rstrip("/") or "/") +
        'T=; command -v timeout >/dev/null 2>&1 && T="timeout 5"; ' +
        'for u in $(ls -1 "$h/" 2>/dev/null); do '
        '  d="$h/$u/lgsm/config-lgsm"; [ -d "$d" ] || continue; '
        '  cj=$(crontab -u "$u" -l 2>/dev/null); '
        '  for g in $(ls -1 "$d" 2>/dev/null); do '
        '    [ -x "$h/$u/$g" ] || continue; '
        '    cf=$(for f in ' + cfgs + '; do x="$d/$g/$f"; [ -f "$x" ] && [ ! -L "$x" ] || continue; '
        '        $T head -c %d "$x" 2>/dev/null | grep -E "^[[:space:]]*(port|startparameters)="; '
        '        done); ' % LGSM_CFG_READ_MAX +
        '    p=$(printf "%s\\n" "$cf" | grep -E "^[[:space:]]*port=" | tail -n 1 '
        '        | sed "s/^[^=]*=//" | grep -oE "[0-9]+" | head -n 1); '
        '    sp=$(printf "%s\\n" "$cf" | grep -E "^[[:space:]]*startparameters=" | tail -n 1); '
        '    case "$sp" in *"\\${port}"*|*"\\$port"|*"\\$port"[!A-Za-z0-9_]*) ;; *) p=0;; esac; '
        '    b=$(ls -1 "$h/$u/lgsm/backup/" 2>/dev/null | grep -cE "\\.(tar|tgz|zip)"); '
        '    mf="$h/$u/lgsm/mods/installed-mods.txt"; m=0; ' +
        ('    [ -f "$mf" ] && [ ! -L "$mf" ] && m=$($T head -c %d "$mf" 2>/dev/null | grep -c .); '
         % LGSM_CFG_READ_MAX) +
        '    c=$(printf "%s\\n" "$cj" | grep -vE "^[[:space:]]*(#|$)" | grep -c .); '
        '    a=$(printf "%s\\n" "$cj" | grep -cE "@reboot|monitor"); '
        '    echo "FOUND|$u|$g|${p:-0}|${b:-0}|${m:-0}|${c:-0}|${a:-0}"; '
        '  done; '
        'done'
    )


def discover_linuxgsm_servers(server):
    """Find LinuxGSM instances ALREADY installed on `server`, across every user account.

    Each LinuxGSM server usually lives under its own Ubuntu user. One sudo round trip: for each
    /home/<user> that has an lgsm/config-lgsm/<gameservername>/ dir and a matching executable
    ./<gameservername> script, report (user, lgsm_name, port). The port is the one LinuxGSM's own
    config gives the game, or None when it gives none (see _discover_scan_script); the import reads
    a None from LinuxGSM's `details` before it stores anything. The caller maps <gameservername> to
    the panel's game_type and skips servers already added. Sudo is required because game-user home
    dirs aren't world-readable. Best-effort — returns [] on any failure.
    """
    script = _discover_scan_script()
    try:
        # On the panel's OWN host with the helper installed, this is a verb: the helper walks /home
        # itself and reads the crontabs, which is the only part that ever needed root. Remote hosts
        # keep the shell form — it travels over SSH and never touches the local sudoers file.
        if is_local_server(server) and helper_present():
            out, _, rc = _exec_local_argv(_priv.helper_argv("lgsm-discover", []), timeout=45)
        else:
            out, _, rc = run_command(server, script, timeout=45, sudo=True)
    except Exception:
        _log.debug("discover_linuxgsm_servers: scan command failed", exc_info=True)
        return []
    if rc != 0:
        return []
    found = []
    for line in (out or "").splitlines():
        entry = _discovered_instance(line)
        if entry is not None:
            found.append(entry)
    return found


def _discovered_count(x):
    """A FOUND| field as a non-negative int; 0 for anything that is not plain digits, or too long.

    The port comes from the game account's own LinuxGSM config (the first digit run of its port=
    line), so its length is the account's to choose: past CPython's 4300-digit limit int() raised
    ValueError out of the host's whole discovery. Nine digits covers every count and port.
    """
    x = (x or "").strip()
    return int(x) if x.isascii() and x.isdecimal() and len(x) <= 9 else 0


def _discovered_instance(line):
    """One `FOUND|user|game|port|backups|mods|cron|autostart` line as a dict, else None."""
    if not line.startswith("FOUND|"):
        return None
    parts = line.split("|")
    if len(parts) < 8:
        return None
    user, lgsm_name = parts[1].strip(), parts[2].strip()
    port = _discovered_count(parts[3])
    if not (user and lgsm_name):
        return None
    return {
        "user": user,
        "lgsm_name": lgsm_name,
        "port": port or None,
        "backups": _discovered_count(parts[4]),
        "mods": _discovered_count(parts[5]),
        "cron": _discovered_count(parts[6]),
        "autostart": _discovered_count(parts[7]) > 0,
    }


# The charset models._validate_shell_ident enforces on assignment, applied again here to rows that
# were LOADED — which that hook never sees. See game_user_cmd below.
_SAFE_GAME_IDENT = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}\Z")


# ── The ONE builder of a command that runs AS a game account ──────────────────────────────────
# GHSA-hh39-76g3-wxcx. GameServer.short_name is the Linux account a server runs as, and lgsm_name
# ('<game_type>server') its LinuxGSM script. Both went into `sudo -u <account> bash -c '<body>'`:
# the account AHEAD of `bash -c`, where the shell that runs sudo parses it, and both again inside
# the body (`cd /home/<account> && ./<script>`). The model's @validates hook pins their charset on
# ASSIGNMENT only. A row LOADED from the database is never checked, and three things put an
# unchecked row there: a database written before the validator existed, a panel backup restored
# over the live one, and a hand edit of data/panel.db. Twenty-five builders — seven in game.py,
# eleven in cron.py, seven in two route modules — interpolated the account raw, and the panel's
# own player polling reaches several of them with nobody watching — so short_name="x; curl …|sh; #" ran as the
# panel's account on its own host, and as the SSH login (the identity the panel escalates with) on
# a remote.
#
# So no builder spells `sudo -u` itself any more. It asks this, and this REFUSES a name that is not
# one plain account word before any text is built from it. Refusing and not only quoting, because a
# quoted name is still a name sudo resolves: "#0" is uid 0 to sudo, and "root" is root — which
# LinuxGSM itself refuses to run as, so no real server has it. A unit gate fails the build on any
# `sudo -u <interpolated>` in panel/ outside these two builders.
class UnsafeGameAccount(ValueError):
    """An account or LinuxGSM script name that must not be put into a command."""


# What a refused command answers: the (out, err, rc) run_as_game_user, read_as_game_user and
# send_console_command have always returned for it. rc 1 with nothing on stdout is how every caller
# already spells "could not run" — never an empty result, which is how a failed read has been
# mistaken for a healthy one before.
GAME_ACCOUNT_REFUSED = ("", "invalid account or script name", 1)
# A console line holding a control character (below U+0020, or DEL). See send_console_command.
CONSOLE_CONTROL_REFUSED = ("", "a console line cannot contain control characters or line breaks", 1)


def console_has_control(text):
    """True when `text` holds a character a terminal acts on rather than shows (C0 or DEL)."""
    return any(ord(c) < 32 or ord(c) == 127 for c in text or "")


def game_idents_ok(*names):
    """True when every name is a plain account/script word a command may carry."""
    return all(isinstance(n, str) and _SAFE_GAME_IDENT.match(n) and n != "root" for n in names)


def _require_game_idents(user, selfname=None):
    if not game_idents_ok(user, *(() if selfname is None else (selfname,))):
        raise UnsafeGameAccount(GAME_ACCOUNT_REFUSED[1])


# Every game-account shell starts with this. sudo keeps the caller's working directory: the panel
# unit's WorkingDirectory on its own host, and the SSH login's home on a remote. Both sit under a
# home the game account cannot enter (0750 on Ubuntu). GNU find saves the directory it starts in
# and returns to it before exiting (findutils find/util.c, record_initial_cwd and
# cleanup_initial_cwd); when it cannot, it prints "Failed to restore initial working directory"
# and exits 1 AFTER a complete listing. The file browser reads rc 1 as "unreadable", so it called
# folders it had just listed unreadable. `/` is enterable by every account, and nothing a body
# does relies on where it starts: that place was one the account could not use anyway. Put here,
# in the shell text, it holds on every transport (local, paramiko, tailscale ssh) and under the
# user scope wrapper, which a Popen cwd= would not reach.
GAME_SHELL_CWD = "cd / || exit; "


def game_user_cmd(user, inner, selfname=None):
    """`sudo -u <user> bash -c 'cd / || exit; <inner>'`: the account validated, both halves quoted.

    `selfname` is the LinuxGSM script name. A caller whose `inner` names the script MUST pass it:
    the body is built before this is called, so this is where the name is checked. The body starts
    in `/` (see GAME_SHELL_CWD). Raises UnsafeGameAccount; a caller that returns (out, err, rc)
    wants shell_as_game_user, which turns the raise into GAME_ACCOUNT_REFUSED.
    """
    _require_game_idents(user, selfname)
    return f"sudo -u {_quote(user)} bash -c {_quote(GAME_SHELL_CWD + inner)}"


def game_user_exec_cmd(user, argv, selfname=None):
    """`sudo -u <user> <argv…>` — one program and its arguments, no shell body.

    Held to the same check, every word quoted. Raises UnsafeGameAccount. It starts in the
    caller's working directory, which the account usually cannot enter (see GAME_SHELL_CWD):
    fine for `cat`, `rm` and `python3 -c`, which never go back to it. A program that saves and
    restores its starting directory, as GNU find does, belongs in game_user_cmd instead.
    """
    _require_game_idents(user, selfname)
    return " ".join([f"sudo -u {_quote(user)}"] + [_quote(str(a)) for a in argv])


def shell_as_game_user(server, user, sh, timeout=30, selfname=None, scope=False, stdin_text=None):
    """Run shell `sh` AS the game account; (out, err, rc).

    An unsafe account or script name sends nothing and answers GAME_ACCOUNT_REFUSED. `sh` is
    panel-built text; pass `selfname` whenever it names the LinuxGSM script (see game_user_cmd).
    `stdin_text`, when given, is the command's stdin (see run_command): text that should not be in
    the command line sudo logs.

    `scope` is for a command that can leave a game server running. On the panel's own host it is
    started in a transient scope of the user manager when it can be (user_scope_argv), so the
    server is not left in the panel's cgroup. Remote hosts are unaffected: there the command runs
    in the SSH login's own session scope, nothing of the panel's.
    """
    try:
        cmd = game_user_cmd(user, sh, selfname=selfname)
    except UnsafeGameAccount:
        _log.warning("refusing to run as an unsafe account/script name")
        return GAME_ACCOUNT_REFUSED
    if scope and is_local_server(server):
        cmd = " ".join(user_scope_argv() + [cmd])
    # The command self-escalates via `sudo -u`, so it must not be wrapped in root sudo too. stdin_text
    # only when given: a caller that hands none sends run_command exactly the call it always made.
    kw = {} if stdin_text is None else {"stdin_text": stdin_text}
    return run_command(server, cmd, timeout=timeout, sudo=False, **kw)


# ── Keeping a game server out of the panel's cgroup without the helper ─────────────────────────
# With the helper, lgsm-command and cron-run-now give a game server a scope of its own under the
# SYSTEM manager (tools/panel-helper, "A game server's own scope"). A per-user install WITHOUT the
# helper has no root to ask, but it has its own user manager, which will put a command — sudo, and
# the game account's processes under it, which it accepts though they are another uid's — in a
# scope beside the panel's unit instead of inside it. Then a `systemctl --user stop` of the panel
# leaves the server alone. A system install without the helper keeps today's placement: its
# grant names only the helper, so there is nothing to ask.
USER_SCOPE_ARGV = ("systemd-run", "--user", "--scope", "--collect", "--quiet", "--")
_USER_UNIT = os.path.expanduser("~/.config/systemd/user/linuxgsm-panel.service")
_USER_SCOPE = {"ok": None, "at": 0.0}
_USER_SCOPE_RETRY = 600.0
# The LinuxGSM actions that can leave the server running: tools/panel-helper's
# SCOPED_START_ACTIONS | SCOPED_MAINT_ACTIONS, which a unit check holds this equal to.
SCOPED_LGSM_ACTIONS = frozenset(("start", "restart", "monitor", "update", "force-update",
                                 "validate", "backup", "mods-update", "wipe", "full-wipe",
                                 "workshop-update"))


def user_scope_argv():
    """Return the argv prefix that starts a command in a new scope of this account's user manager.

    [] where that cannot be done: not a per-user install, or a probe found no user manager to ask.

    Asked by RUNNING it once (`systemd-run --user --scope -- true`): the unit file's presence says
    which install this is, not whether XDG_RUNTIME_DIR reaches a manager from here. A failed probe
    is asked again after ten minutes rather than believed for the life of the process; a
    successful one is kept. [] is today's behaviour, never a failed start.
    """
    now = time.monotonic()
    if _USER_SCOPE["ok"] is None or (not _USER_SCOPE["ok"]
                                     and now - _USER_SCOPE["at"] > _USER_SCOPE_RETRY):
        ok = False
        if os.path.exists(_USER_UNIT):
            _out, _err, rc = _exec_local_argv(list(USER_SCOPE_ARGV) + ["true"], timeout=15)
            ok = rc == 0
        _USER_SCOPE.update(ok=ok, at=now)
    return list(USER_SCOPE_ARGV) if _USER_SCOPE["ok"] else []


def reset_user_scope_probe():
    """Forget user_scope_argv's answer, so the next call asks the user manager again.

    A FAILED probe is believed for _USER_SCOPE_RETRY seconds. Right after the panel host boots,
    the panel can start before the user manager answers, and a start made inside those ten minutes
    would put the game in the panel's own cgroup — where the next panel stop ends it. The restore
    after a reboot asks this first, then waits for a scope (host_reboot._await_user_scope).
    """
    _USER_SCOPE.update(ok=None, at=0.0)


def create_game_user(server, user, timeout=30):
    """Create an account the panel will act AS, and put it in the group its grant names.

    Every caller of `user-create` creates an account the panel then drives with `sudo -u` — a game
    instance's user, or the shared GMod content user. On the panel's own host with the narrow
    sudoers grant, being able to become that account is exactly what the second grant line allows,
    and that line names a GROUP (see privileged.GAME_GROUP). An account created outside the group
    is one the panel cannot drive, which is the bug this pairing exists to stop happening again —
    silently, one new server at a time.

    The group step is local-only and best-effort: a remote host's sudoers is the operator's to
    arrange and the group means nothing there, and an older helper without the verb must not turn
    a working server install into a failed one. Returns user-create's own (out, err, rc).
    """
    out, err, rc = run_privileged(server, "user-create", [user], timeout=timeout)
    if rc == 0:
        enrol_game_user(server, user)
    return out, err, rc


def enrol_game_user(server, user):
    """Put an EXISTING account in the group the panel's narrow sudoers grant names.

    On the panel's own host. Returns None when that is done or not needed, else the reason it was
    not — the helper's own words when it refused (an account that can already reach root is never
    enrolled).

    Two callers, because an account reaches the panel two ways: create_game_user makes one, and
    discovery IMPORTS one somebody else made. The import used to add a GameServer row and nothing
    else, and every per-account helper verb (lgsm-command, the file and backup reads, crontab-list)
    refuses an account outside the group on a narrow-grant install — so an imported server showed
    up, could not be started, stopped or downloaded from, and nothing said why until install.sh
    next ran as root and enrolled it.

    Not needed: a remote host (the group means nothing there), and the panel's OWN account — the
    helper already accepts the account that invoked it, and would refuse to enrol it anyway, since
    the panel user holds sudo rules of its own. Never raises: the caller's own work has succeeded
    by the time this runs, and an older helper without the verb must not turn that into a failure.
    """
    if not is_local_server(server):
        return None
    try:
        import pwd
        if user == pwd.getpwuid(os.getuid()).pw_name:
            return None
    except (ImportError, KeyError):
        # No passwd entry for our own uid: it cannot be the panel's own account, so enrol it.
        pass
    try:
        _, g_err, g_rc = run_privileged(server, "gameuser-group", [user], timeout=15,
                                        merge_stderr=False)
    except Exception:
        _log.debug("gameuser-group failed (non-fatal)", exc_info=True)
        return "the enrolment could not be run"
    if g_rc != 0:
        # 400: the helper's refusal names the sudoers file and line to narrow, which must survive.
        reason = (g_err or "").strip()[:400] or ("exit status %s" % g_rc)
        _log.warning("could not add %s to %s: %s", user, _priv.GAME_GROUP, reason)
        return reason
    return None


def read_as_game_user(server, user, sh, timeout=30, selfname=None):
    """Run a READ-ONLY shell snippet as a game account, and return (out, err, rc).

    `selfname` is the LinuxGSM script name, and a caller whose `sh` names it MUST pass it — the
    console reads do, because GameServer.console_log is `…/log/console/<lgsm_name>-console.log`
    and lgsm_name is `<game_type>server`, both loaded from the database. Without it the account
    was checked and the script name went into the body unchecked (GHSA-hh39-76g3-wxcx, found in
    review of the first fix): game_type="mc; <cmd>; #" ran <cmd> from the console poller every two
    seconds for as long as anyone had that console open.

    For the reads that genuinely need that account's permissions rather than root: a game user's
    home is 0750, so the panel user cannot traverse it, and the console log lives three levels
    inside it. These used to be plain `run_command(server, "tail …")` calls with no `sudo=`, which
    means they inherited `server.sudo_enabled` — True on the panel's own host row — and went out
    as `sudo bash -c 'tail …'`. Root could read the file, so it worked, and under the narrow
    sudoers grant it is refused outright.

    Running as the ACCOUNT is both the fix and the smaller privilege: it is what the narrow grant
    permits, it works unchanged on a host with the wide grant, and a console read stops being a
    root operation. `sh` is panel-built text, never user input; `user` is validated here for the
    reason run_as_game_user gives at length.
    """
    return shell_as_game_user(server, user, sh, timeout=timeout, selfname=selfname)


def run_as_game_user(server, user, action, timeout=30, selfname=None, answers=None,
                     tee_log=False):
    """Run ONE LinuxGSM action as the instance's Ubuntu user, from its home dir.

    `user` is the (possibly custom) account name; `selfname` is the LinuxGSM script name (always
    '{game_type}server' — canonical). They differ when the instance was given a custom name: only
    the user is renamed, the script stays canonical. Defaults selfname to user for standard
    installs.

    `action` is ONE word from privileged.LGSM_ACTIONS — not a command line. It used to be a shell
    fragment the callers assembled ("details 2>&1", 'mods-install <<< "abort"', a redirect into a
    log file followed by `cat`), which is why this function could not route through a privileged
    verb and had to shell out. `answers` and `tee_log` carry what those fragments were really for:
    the keystrokes LinuxGSM prompts for, and the tail-able log a long action writes.

    TWO TRANSPORTS, and the local one is why this changed at all. On the panel's own host with the
    helper installed it is now the `lgsm-command` verb, because the narrow sudoers grant install.sh
    writes permits the helper and nothing else — the old `sudo -u <user> bash -c ...` was not
    covered by it, so on a hardened install every server control silently failed while the
    dashboard's port-scan path still showed servers online. See tools/panel-helper:do_lgsm_command.
    Remote hosts keep the shell form: their sudoers is the operator's business, and nothing about
    it changed.
    """
    selfname = selfname or user
    # Validated HERE, at the one choke point every mods_* call goes through. files.py explains at
    # length why the model's @validates hook is not enough: it fires on ASSIGNMENT and never on a
    # row loaded from the database, so a row written before the validator existed, or restored
    # from a tampered backup, reaches this code unchecked. `user` is interpolated ahead of `sudo`,
    # so it breaks out as the PANEL user, and `selfname` lands inside the bash -c script body.
    # Demonstrated: user="x; id > /tmp/pwned; #" produced `sudo -u x; id > /tmp/pwned; # bash -c`.
    if not game_idents_ok(user, selfname):
        _log.warning("refusing to run as an unsafe account/script name")
        return GAME_ACCOUNT_REFUSED
    answers = [str(a) for a in (answers or [])]
    arg_answers = ",".join(answers) if answers else "-"
    verb_args = [user, selfname, action, arg_answers, "yes" if tee_log else "no"]
    # Both transports are held to the SAME table, so a value one would refuse cannot reach the
    # other. Without this the shell path would keep accepting whatever it could quote.
    try:
        _priv.check_args("lgsm-command", verb_args)
    except Exception as exc:
        return _lgsm_args_refused(exc)

    if is_local_server(server) and helper_present():
        return _lgsm_command_via_helper(verb_args, timeout)

    # Remote, or a host whose install.sh run predates the helper: the pre-helper shell form.
    body = _lgsm_shell_body(user, selfname, action, answers, tee_log)
    # `export`, not a `TERM=xterm cmd` prefix: with `answers` the command is a PIPELINE, and a
    # prefix would set TERM for printf and leave LinuxGSM emitting `tput: unknown terminal`.
    inner = f"cd /home/{_quote(user)} && export TERM=xterm && {body}"
    return shell_as_game_user(server, user, inner, timeout=timeout, selfname=selfname,
                              scope=action in SCOPED_LGSM_ACTIONS)


def _lgsm_command_via_helper(verb_args, timeout):
    """run_as_game_user on the panel's own host with the helper: the `lgsm-command` verb."""
    try:
        argv = _priv.helper_argv("lgsm-command", verb_args)
    except Exception as exc:
        # Unreachable while check_args above agrees with it — they read the same table. It is
        # here because this function's contract is a TUPLE and never a raise: every caller
        # unpacks (out, err, rc), and several run inside a background thread whose only
        # report to the user is that rc. A raise here reached them as silence.
        return _lgsm_args_refused(exc)
    out, err, rc = _exec_local_argv(argv, timeout=timeout)
    # The shell form used `2>&1` and every caller reads LinuxGSM's errors out of stdout, so
    # merge here too — switching transport must not move a message from one stream to the other.
    return ("\n".join(x for x in (out, err) if x)).strip(), "", rc


LGSM_ARGS_UNCHECKED = "the panel could not check this LinuxGSM action's arguments"


def _lgsm_args_refused(exc):
    """run_as_game_user's (out, err, rc) for an argument check that raised `exc`.

    The rc and the stderr slot reach the operator: the sync actions put `err` into the route's
    message (server_detail._run_sync_action). A VerbError's text is fixed by design and never
    carries the rejected value (privileged.VerbError), so it is passed on. Anything else — a bug,
    a KeyError, an OSError reading the helper — is not the panel's wording and may carry a path or
    a value, so the operator gets fixed text and the log gets the exception.
    """
    if isinstance(exc, _priv.VerbError):
        _log.warning("refusing LinuxGSM action: %s", exc)
        return "", str(exc), 1
    _log.warning("refusing LinuxGSM action: the argument check failed", exc_info=exc)
    return "", LGSM_ARGS_UNCHECKED, 1


def _lgsm_shell_body(user, selfname, action, answers, tee_log):
    """run_as_game_user's pre-helper shell body: the action, its answers, its log and `2>&1`."""
    body = f"./{_quote(selfname)} {_quote(action)}"
    if answers:
        # `printf` rather than a here-string: the answers are arguments to it, so none of them is
        # ever part of the text bash parses.
        body = "printf '%s\\n' " + " ".join(_quote(a) for a in answers) + " | " + body
    if tee_log:
        # Mirrors panel/routes/_shared.py:_action_log_path, which is what the live console tails.
        # `: >` truncates so each run starts the tail at byte 0, BEFORE the follower opens it, so
        # it never replays the previous run's output.
        #
        # The output is streamed back WHILE the action runs, by a follower (`tail --pid`) rather
        # than a `cat` at the end. With the `cat`, the SSH channel carried nothing for the whole
        # action, and _drain_exec's silence bound — which exists for a remote that never answers
        # — turned the caller's timeout into a hard wall-clock limit on paramiko hosts: a 40-minute
        # validate was cut off at 30 and reported as failed while LinuxGSM kept running. Now the
        # channel goes quiet only when the console the operator is watching does.
        #
        # The ACTION writes to the file, never to the channel: `tee` in its pipeline would kill
        # LinuxGSM with SIGPIPE on its next line once the channel is closed (the drain giving up,
        # or the panel restarting), mid-update. Here only the follower dies; the action finishes
        # and the file keeps its output. `wait` keeps LinuxGSM's exit code rather than tail's.
        logf = _quote(f"/home/{user}/.panel-{action}.log")
        body = (f": > {logf}; {{ {body}; }} >> {logf} 2>&1 & pid=$!; "
                f"tail -n +1 -f --pid=$pid {logf} 2>/dev/null; wait $pid; exit $?")
    else:
        body = f"{body} 2>&1"
    return body


# Slight CPU priority edge for game processes (root-only to set negative). tools/panel-helper's
# GAME_NICE is its copy — the nice a server the helper starts begins at — and the root-owned helper
# cannot import this one, so a unit check holds the two equal.
GAME_PRIORITY_NICE = -1


def _renice_targets(server, users):
    """`users` without the panel's OWN account, on the panel's own host.

    `renice -u` changes every process the account owns. Where LinuxGSM runs as the panel's own
    account (a layout the helper accepts), that is the panel too: the keeper reniced the panel to
    GAME_PRIORITY_NICE every two minutes, undoing priority.conf's Nice=10 for it. A server the
    helper starts already begins at that nice (tools/panel-helper's GAME_NICE), so what this gives
    up, for that one account, is only the keeper's backstop after a cron restart.
    """
    users = [u for u in users if u]
    if not is_local_server(server):
        return users
    try:
        import pwd
        me = pwd.getpwuid(os.getuid()).pw_name
    except (ImportError, KeyError):
        return users
    return [u for u in users if u != me]


def set_game_priority(server, user, nice=GAME_PRIORITY_NICE):
    """Give a game user's processes a small CPU-priority edge by renicing them.

    A NEGATIVE nice is root-only, so this runs via sudo (as root, NOT the game user). Best-effort —
    a failure just leaves the game at its default nice. Called right after a panel start/restart so
    the freshly spawned game process gets the boost; the periodic keeper (set_game_priority_bulk)
    then holds it there even for servers the LinuxGSM monitor cron restarts as the game user.
    """
    if not _renice_targets(server, [user]):
        return
    try:
        run_privileged(server, "renice-users", [str(int(nice)), user], timeout=15,
                       merge_stderr=False)
    except Exception:
        _log.debug("set_game_priority failed (non-fatal)", exc_info=True)


# tools/panel-helper's exit status when it refuses an argument (main(): validate() raised). Nothing
# it runs exits with it for a verb here: renice reports failure as 1.
_HELPER_REFUSED_ARGS = 2


def set_game_priority_bulk(server, users, nice=GAME_PRIORITY_NICE):
    """Renice ALL processes of several game users in ONE root command (negative nice needs root).

    The panel boosts a game on its own start/restart, but the LinuxGSM monitor cron restarts a
    crashed server AS the game user — which can't lower its own nice — so it drops back to 0. The
    periodic keeper calls this to re-apply the edge to every game, however it (re)started. A user
    with no running processes is a harmless no-op. `users` are validated instance names (no
    injection risk). Best-effort.
    """
    users = _renice_targets(server, users)
    if not users:
        return
    try:
        _, _, rc = run_privileged(server, "renice-users", [str(int(nice))] + list(users),
                                  timeout=20, merge_stderr=False)
    except Exception:
        _log.debug("set_game_priority_bulk failed (non-fatal)", exc_info=True)
        return
    if rc == _HELPER_REFUSED_ARGS and len(users) > 1 and is_local_server(server):
        # The helper validates the whole argument list or none of it, and it refuses an account
        # outside the panel's game-account group — an imported sudo-capable install, or one
        # install.sh took out of the group. One such account on the panel host left EVERY game
        # there at nice 0, every pass, silently. So when the batch is refused, go one account at a
        # time: a refusal then costs only the account it is about.
        #
        # ONLY on that refusal. renice itself exits 1 whenever one listed account has no process
        # ("failed to get priority ... No such process") — any stopped server — having reniced the
        # rest; retrying on that would turn every keeper pass into one sudo call per server.
        for user in users:
            set_game_priority(server, user, nice)


# A process younger than this is not judged. The panel's own reads run AS the game account at the
# panel's nice (sudo keeps the caller's nice): gamedig for 1-3 s, the console's stat and tail, a
# config `cat`. So does LinuxGSM's monitor cron, every few minutes. Any of them seen mid-run would
# read as "a game process is off its priority" on almost every pass. A game that really restarted
# at nice 0 is caught one keeper pass later.
_PRIORITY_SETTLE_SECONDS = 30
_PS_END = "@@lgsm-ps-end"


def game_users_off_priority(server, users, nice=GAME_PRIORITY_NICE):
    """The accounts in `users` that have a settled process whose nice is not `nice`.

    The priority keeper renices every game account on every host every two minutes, as root — a
    privileged call each time, three journal lines — though after the first pass the processes
    are already there. Reading nice values needs no privilege, so the keeper reads first and
    renices only the accounts that drifted. `[]` is "nothing to do".

    None when it could not tell — the read failed or was cut short, or it could not see other
    users' processes at all (/proc mounted hidepid: no root-owned process in the list). The caller
    then renices every account, as it always did: an empty read is never "all at priority".

    Unprivileged on both kinds of host: `ps` as the panel's account here, as the SSH login on a
    remote. `ruid` because renice -u matches the REAL uid; uids come from getent, which still
    answers for the accounts that exist when one of them does not (exit 2). Its exit status rides
    along (`@@ <rc>`): a getent that is missing or whose lookup failed names no account at all, and
    without its status that silence parsed as "no game process here" — nothing reniced, forever.
    """
    users = sorted({u for u in users if game_idents_ok(u)})
    if not users:
        return []
    cmd = ('getent passwd %s; echo "@@ $?"; ps -e -o ruid=,etimes=,ni= && echo %s'
           % (" ".join(_quote(u) for u in users), _PS_END))
    try:
        out, _, rc = run_command(server, cmd, timeout=15, sudo=False)
    except Exception:
        return None
    if rc != 0:
        return None
    return _off_priority_from(out, users, int(nice))


# getent's exit statuses that are an answer: 0 (every account found), 2 (some keys not found — the
# others are still listed). 1 (database unknown), 3, and 127 (no getent) are not.
_GETENT_ANSWERED = ("0", "2")


def _getent_cut(lines):
    """The index of the `@@ <rc>` line, when getent answered and ps ran to its end; else None."""
    if not lines or lines[-1] != _PS_END:
        return None
    for i, ln in enumerate(lines):
        f = ln.split()
        if f[:1] == ["@@"]:
            return i if len(f) == 2 and f[1] in _GETENT_ANSWERED else None
    return None


def _uids_named(lines, users):
    """{uid: {account names}} from `getent passwd` lines, for the accounts in `users` only."""
    names_by_uid = {}
    for ln in lines:
        parts = ln.split(":")
        if len(parts) > 2 and parts[0] in users and parts[2].isdecimal():
            names_by_uid.setdefault(int(parts[2]), set()).add(parts[0])
    return names_by_uid


def _ps_rows(lines):
    """(real uid, age in seconds, nice as text) for each well-formed `ps -o ruid=,etimes=,ni=` line."""
    for ln in lines:
        f = ln.split()
        if len(f) == 3 and f[0].isdecimal() and f[1].isdecimal():
            yield int(f[0]), int(f[1]), f[2]


def _off_priority_from(out, users, nice):
    """game_users_off_priority's parse of its read; None when that read is unreadable.

    The read is `getent …; echo "@@ <getent's rc>"; ps … && echo END`.
    """
    lines = [ln.strip() for ln in (out or "").splitlines()]
    cut = _getent_cut(lines)
    if cut is None:
        return None
    names_by_uid = _uids_named(lines[:cut], users)
    seen_root, off = False, set()
    for uid, age, ni in _ps_rows(lines[cut + 1:-1]):
        seen_root = seen_root or uid == 0
        if uid in names_by_uid and age >= _PRIORITY_SETTLE_SECONDS and ni != str(nice):
            off |= names_by_uid[uid]
    return sorted(off) if seen_root else None


def _tmux_live_socket_sh(selfname):
    """Shell that sets $SOCK to the tmux socket holding a LIVE `<selfname>` session.

    LinuxGSM makes a fresh `<selfname>-<random>` socket on every (re)start and the dead ones linger,
    so picking the first match blindly can land on a STALE socket — then send-keys/capture-pane
    silently no-op, which breaks console reads AND kick/ban/say for any server that has ever
    restarted. Iterate the matches and take the one with a live session; emit NO_SESSION + exit 3
    when none is live.
    """
    return (
        'D=/tmp/tmux-$(id -u); SOCK=""; '
        f'for s in $(ls -1 "$D" 2>/dev/null | grep "^{selfname}-"); do '
        f'tmux -L "$s" has-session -t {selfname} 2>/dev/null && {{ SOCK="$s"; break; }}; done; '
        '[ -z "$SOCK" ] && { echo NO_SESSION; exit 3; }; '
    )


def send_console_command(server, user, command, timeout=20, selfname=None, mark=False):
    """Inject a command into a LinuxGSM instance's live console.

    LinuxGSM runs every server inside a tmux session named `<selfname>` on a
    private socket `<selfname>-<random>` in the user's tmux dir. We drive that
    with `tmux send-keys`, which works for EVERY game — including ones (e.g. cod)
    that don't expose LinuxGSM's own `send` subcommand. Returns rc 3 with
    NO_SESSION when the server isn't running (no tmux session to send to).

    mark=True prints `PANE_MARK <history_size> <cursor_y> <pane_width>` first, in the same round
    trip: where the pane stood just before the command was typed, so a capture can read only what
    came after (game.capture_console's `since`), and the width that row number holds for.
    """
    selfname = selfname or user
    # The same guard run_as_game_user applies, for the same reason it gives at length: the model's
    # @validates hook fires on ASSIGNMENT and never on a row loaded from the database, so a row
    # written before the validator existed, restored from a backup, or edited straight in
    # data/panel.db reaches here unchecked. `user` sits AHEAD of the `bash -c`, so it breaks out at
    # the shell that runs sudo — as the panel's SSH account, which on a remote host is the identity
    # the panel escalates with — and `selfname` lands inside the script body via the grep and the
    # has-session in _tmux_live_socket_sh. `command` was already quoted; these two were not, and
    # this was the one `sudo -u <account>` builder in this file with no check at all. Returns the
    # tuple every caller unpacks, never a raise (game.py reads out[2] as the rc).
    if not game_idents_ok(user, selfname):
        _log.warning("refusing to send to an unsafe account/script name")
        return GAME_ACCOUNT_REFUSED
    pos = (f'tmux -L "$SOCK" display -p -t {selfname} '
           '"PANE_MARK #{history_size} #{cursor_y} #{pane_width}" && '
           if mark else '')
    # `--` before the text: tmux parses its arguments as flags until one does not start with "-",
    # so a console command like `-R` or `-X ...` was taken as send-keys' own option (a reset, an
    # "unknown flag" error) and never typed into the console.
    # -l: the text is typed as characters. Without it tmux first looks the whole argument up as a
    # KEY NAME, so a console line that is exactly `C-c`, `C-z`, `Escape` or `0x3` sent that key (an
    # interrupt or a suspend of the game in the pane), not the text. Enter, which must be the key,
    # goes in a second send-keys in the same tmux command (`\;`), so the two are not interleaved.
    # tmux ends a command at an argument that ENDS in ";" (cmd-parse.y, cmd_parse_from_arguments)
    # and drops that ";", unless a backslash precedes it, which it turns into the ";". So a Source
    # line like `sv_cheats 0;` lost its ";" and Enter was run as a command of its own: nothing was
    # submitted. A trailing ";" goes as "\;", which tmux types as ";".
    typed = command[:-1] + "\\;" if command.endswith(";") else command
    # -l types each character as its own key, and a key that IS a control byte reaches the pane's
    # tty as one: U+0003 interrupted the game (^C), U+001A suspended it, U+001C quit it, and a
    # newline submitted a second console line. -l closed the key NAMES, not the bytes. The custom
    # command template has always refused these; a free-form line and a custom argument whose
    # stored pattern lets them through now meet the same rule here, where every sender passes.
    if console_has_control(command):
        _log.warning("refusing a console line that holds a control character")
        return CONSOLE_CONTROL_REFUSED
    inner = (_tmux_live_socket_sh(selfname) + pos
             + f'tmux -L "$SOCK" send-keys -t {selfname} -l -- {_quote(typed)} \\; '
               f'send-keys -t {selfname} Enter')
    console_sent[(getattr(server, "id", None), user)] = time.time()   # the console poller wakes on it
    return shell_as_game_user(server, user, inner, timeout=timeout, selfname=selfname)


# When a line was last typed into each (host id, account)'s console: a console the poller has let
# rest (routes/console_rest.py) is read again at once, for the reply.
console_sent = register_remote_cache({})


def remote_public_ip(server):
    """Best-effort public IPv4 of the remote (or the panel host for local).

    The host's own default-route address first (_gamedig_host: `ip route get`, no packet sent, cached
    an hour): when it is public, that is the answer and no third party is asked. Only behind NAT (a
    cloud VM's private address) one HTTPS service is asked, then the same question over DNS for a host
    where curl is missing or outbound HTTPS is blocked. A second HTTPS service covered no failure the
    first did not, and told one more third party that this host exists (OWASP Top 10 Privacy Risks P10).
    """
    if (own := global_ipv4(_gamedig_host(server))):
        return own
    # With Settings -> Outside services' public address switch off the tuple is empty: no service is
    # asked and the answer is "" (the caller shows the host's own address).
    for cmd in ("curl -fsS --max-time 5 https://api.ipify.org", "dig +short myip.opendns.com @resolver1.opendns.com") * _outside.enabled(_outside.PUBLIC_IP):
        try:
            out, _, _ = run_command(server, cmd, timeout=8, sudo=False)
            ip = (out or "").strip().split("\n")[0].strip()
            if re.match(r"^\d{1,3}(\.\d{1,3}){3}\Z", ip):
                return ip
        except Exception:  # nosec B112
            continue   # best-effort: fall through to the next IP-detection command
    return ""


_live_metrics_cache = register_remote_cache({})   # (server.id, short_name, port) -> (exp, dict)
_LIVE_METRICS_TTL = 2      # de-dups concurrent viewers of the SAME server (the detail page polls
#                            every 4s, so a single viewer still gets a fresh read each poll)


# /proc/<pid>/stat, after splitting on the LAST ')' (comm can contain spaces and parens):
# b[1] is STATE, because awk's split(s, b, " ") drops the leading blank. That puts utime at 12 and
# stime at 13. The samplers below summed b[13]+b[14] — stime + CUTIME — and cutime only counts
# reaped children, so a game server burning a core reported ~0% CPU. Named here, and asserted
# against a known stat line in the unit suite, because the off-by-one is invisible in review and
# the symptom is a plausible-looking small number rather than an error.
_STAT_UTIME_IDX, _STAT_STIME_IDX = 12, 13
_STAT_JIFFIES_EXPR = "b[%d]+b[%d]" % (_STAT_UTIME_IDX, _STAT_STIME_IDX)


# ── One sample per HOST, not per game ─────────────────────────────────────────────────────────
# server_live_metrics takes ONE round trip per GAME, and the dashboard polls it for every game the
# viewer can see. Measured against an 80ms link, /api/dashboard/metrics cost
# ceil(servers / _PLAYER_POLL_WORKERS) x latency — 1.05s at 100 servers, ~5s at 500, every 10
# seconds, per open dashboard. (Predicted 400ms at 40 servers; measured 408ms.) Most of that work
# is redundant: each call returns the WHOLE HOST's figures alongside one game's share, so twenty
# games on a host fetched the same host numbers twenty times.
#
# This asks once per host and gets everything. The per-game figures are all keyed on the game's
# Linux user, so a single pass over `ps -eo user=,...` yields every user at once — which means the
# command is a FIXED SIZE no matter how many games run there, rather than growing a fragment per
# game until it stops fitting in a shell. Every game's CPU share is also measured across the same
# 0.25s window as the host's, which the per-game version could not do.
_host_metrics_cache = register_remote_cache({})   # remote id -> (expiry_epoch, parsed dict)

# ONE `ps` per sample. The sample used to run four (`ps | awk` for the jiffies before the 0.25 s
# window and again after it, then one for RSS and one for uptime), each 16-25 ms of CPU on a host
# with ~180 processes: ~120 ms per sample, polled every few seconds by every open dashboard and
# server page. Now one ps lists every process once, and one awk takes everything from that list:
# the RSS and process count per user, the oldest process's age, and the jiffies read from
# /proc/<pid>/stat for the same pids on both sides of the window (a process that exits inside it
# drops out of the second sum, which max(0, ...) clamps, as before). The /proc/stat `cpu` lines
# that bound the window are read by the same awk, so the host's window and the games' are one.
#
# /proc/<pid>/stat is split on the LAST ')' (comm can contain spaces and ')'), then fields
# _STAT_UTIME_IDX and _STAT_STIME_IDX are summed: see _STAT_JIFFIES_EXPR.
_AWK_CPU_LINE = ('while ((getline l < "/proc/stat") > 0) if (l ~ /^cpu /) { print l; break } '
                 'close("/proc/stat"); ')


def _awk_jiffies(pids, into):
    """Awk adding each pid's utime+stime (pids: an array of pid -> key) into array `into`."""
    return (f'for (p in {pids}) {{ f = "/proc/" p "/stat"; if ((getline line < f) > 0) {{ '
            f'n = split(line, a, ")"); split(a[n], b, " "); {into}[{pids}[p]] += '
            f'{_STAT_JIFFIES_EXPR} }} close(f) }} ')


# Every process as `user pid rss etimes`, fed to _HOST_SAMPLE_AWK.
_HOST_PS = "ps -eo user:32=,pid=,rss=,etimes= 2>/dev/null"
#
# The same awk then reads the host's memory, load, cores, uptime and traffic straight from /proc
# (panel/ops/live_read.HOST_PROC_AWK), where they were five more processes.
_HOST_SAMPLE_AWK = (
    '{ gsub(/^ +| +$/, "", $1); u[$2] = $1; r[$1] += $3; c[$1]++; if ($4 > m[$1]) m[$1] = $4 } '
    'END { ' + _AWK_CPU_LINE + _awk_jiffies("u", "s") + 'for (x in s) print "GJA", x, s[x]; '
    'system("sleep 0.25"); ' + _AWK_CPU_LINE + _awk_jiffies("u", "t") +
    'for (x in t) print "GJB", x, t[x]; '
    'for (x in r) print "GAMERAM", x, r[x], c[x]; for (x in m) print "GUP", x, m[x]; ' + _live.HOST_PROC_AWK + '}'
)


def host_live_metrics(server, force=False):
    """Whole-host figures plus EVERY user's process figures, in one round trip.

    Returns {"host": {...}, "users": {username: {...}}, "ports": set(int)} — the caller picks out
    the users and ports it cares about. Cached for the same couple of seconds as the per-game
    version, keyed on the host alone, so which games a particular viewer can see does not change
    whether the sample is reusable.

    No sudo, exactly as server_live_metrics established: every part reads world-readable state.
    """
    now = time.time()
    ck = getattr(server, "id", None)
    if not force:
        hit = _host_metrics_cache.get(ck)
        if hit and hit[0] > now:
            return hit[1]
    # One `ss` per host per portscan._PORT_SCAN_TTL, shared both ways with the port scan: an open
    # dashboard polls this every 10 s and /api/servers' scan every 8 s, and each ran its own `ss`.
    from panel.ops.ssh_manager import portscan as _ps
    known = _ps.fresh_ports(ck, now)
    out, _, _ = run_command(server, _host_sample_cmd(with_ports=known is None), timeout=20, sudo=False)

    host, acc = _parse_host_sample(out)
    if known is not None:
        acc["ports"] = known
    elif acc["ports_read"]:
        _ps.note_ports(ck, now, acc["ports"])
    cpu_lines = acc["cpu"]
    total_delta = 0
    if len(cpu_lines) >= 2 and len(cpu_lines[0]) >= 7 and len(cpu_lines[1]) >= 7:
        total_delta = _cpu_sample(cpu_lines[0], cpu_lines[1], host)
    _ram_disk_percent(host)

    result = {"host": host, "users": _host_users(acc, host, total_delta), "ports": acc["ports"]}
    if out:   # cache a real read only — an empty result is an SSH blip, not a host at 0%
        _host_metrics_cache[ck] = (now + _LIVE_METRICS_TTL, result)
    return result


# The listening ports, each once (no `sort -u`: the parser keeps a set). "PORTS <n>" says the scan
# answered: a host where `ss` printed nothing is a read that did not happen, the same rule as
# portscan._remote_listening_ports, so only an answered scan is shared with it.
#
# Each port is printed once per protocol and account holding it (PORT <port> <tcp|udp> <account>; root's, or an
# owner `ss -e` did not print, with none): portscan.held_by counts a port for a game only when its own account holds
# it (_OWN_PORT_AWK's rule), and the start's port check counts only the protocol the game binds (port_holders).
# Accounts are named from /etc/passwd; one not there is printed as its uid.
_HOST_SS = ("ss -H -ltnue 2>/dev/null | awk 'BEGIN {while ((getline l < \"/etc/passwd\") > 0) {split(l, p, \":\"); "
            "u[p[3]] = p[1]}} {n = split($5, a, \":\"); o = \"\"; for (i = 6; i <= NF; i++) if ($i ~ /^uid:/) "
            "{o = substr($i, 5); if (o in u) o = u[o]} if (!s[a[n] \" \" $1 \" \" o]++) print \"PORT\", a[n], $1, o} "
            "END {if (NR) print \"PORTS\", NR}'")


def _host_sample_cmd(with_ports=True):
    """host_live_metrics' one command: two CPU samples 0.25s apart, the per-user and host figures, disk and ports.

    `with_ports` False leaves out the `ss`, for a host whose ports another read took a moment ago.
    """
    parts = [
        # The two CPU samples 0.25 s apart, every user's jiffies at each, RAM, process count and
        # uptime per user, and the host's memory, load, cores, uptime and traffic: ONE ps and ONE
        # awk (see _HOST_SAMPLE_AWK).
        f"{_HOST_PS} | awk '{_HOST_SAMPLE_AWK}'",
        # The last line `tail -1` took, without the tail.
        "df -B1 / | awk 'NR > 1 {d = $2 \" \" $3} END {if (d != \"\") print \"DISK\", d}'",
    ]
    if with_ports:
        parts.append(_HOST_SS)
    return " ; ".join(parts)


# ── Parsing the two samplers' output, one tagged line at a time ─────────────────────────────────
# Each handler takes (fields, figures, acc): `figures` is the dict being returned (the host's, or
# the one game's), `acc` holds what is combined only after every line is read. A line whose tag has
# no handler, or whose handler's shape check fails, is skipped — as the if/elif chains these
# replace skipped it.

def _put_mem(f, m, _acc=None):
    # Digits checked like every other handler's: a figure that is not one (a `df`/`free` that
    # prints "-" or a warning in its place) raised out of host_live_metrics and server_live_metrics,
    # where every other malformed line is skipped.
    if len(f) >= 3 and f[1].isdecimal() and f[2].isdecimal():
        m["ram_total"], m["ram_used"] = int(f[1]), int(f[2])


def _put_load(f, m, _acc=None):
    if len(f) >= 4:
        m["load"] = [float(f[1]), float(f[2]), float(f[3])]


def _put_disk(f, m, _acc=None):
    if len(f) >= 3 and f[1].isdecimal() and f[2].isdecimal():
        m["disk_total"], m["disk_used"] = int(f[1]), int(f[2])


def _hs_cpu(f, _host, acc):
    if len(f) >= 8:
        acc["cpu"].append([int(x) for x in f[1:8] if x.lstrip("-").isdecimal()])


def _hs_jiffies(f, _host, acc):
    if len(f) >= 3 and f[2].lstrip("-").isdecimal():
        acc[f[0]][f[1]] = int(f[2])          # f[0] is GJA or GJB


def _hs_host_int(f, host, _acc):
    if len(f) > 1 and f[1].isdecimal():
        host[{"CORES": "cores", "UPTIME": "uptime_secs"}[f[0]]] = int(f[1])


def _hs_gameram(f, _host, acc):
    if len(f) >= 4 and f[2].isdecimal() and f[3].isdecimal():
        acc["ram"][f[1]], acc["procs"][f[1]] = int(f[2]), int(f[3])


def _hs_gup(f, _host, acc):
    if len(f) >= 3 and f[2].isdecimal():
        acc["up"][f[1]] = int(f[2])


def _hs_port(f, _host, acc):
    if len(f) >= 2 and f[1].isdecimal():
        acc["ports"].add_fields(int(f[1]), f[2:])


def _hs_ports_read(f, _host, acc):
    acc["ports_read"] = len(f) >= 2 and f[1].isdecimal() and int(f[1]) > 0


_HOST_SAMPLE_LINES = {
    "cpu": _hs_cpu, "GJA": _hs_jiffies, "GJB": _hs_jiffies, "MEM": _put_mem, "LOAD": _put_load,
    "DISK": _put_disk, "CORES": _hs_host_int, "UPTIME": _hs_host_int, "GAMERAM": _hs_gameram,
    "GUP": _hs_gup, "PORT": _hs_port, "PORTS": _hs_ports_read, "NETIF": _netdev.netif_line,
}


def _parse_tagged(out, table, figures, acc):
    """Hand every non-blank line of `out` to its tag's handler in `table`."""
    for line in (out or "").splitlines():
        f = line.split()
        if not f:
            continue
        handler = table.get(f[0])
        if handler is not None:
            handler(f, figures, acc)


def _parse_host_sample(out):
    """(host figures, per-user tables) from host_live_metrics' output."""
    host = {"cpu_percent": 0.0, "ram_used": 0, "ram_total": 0, "ram_percent": 0.0,
            "disk_used": 0, "disk_total": 0, "disk_percent": 0.0, "load": [0, 0, 0],
            "cores": 1, "uptime_secs": 0, "net_rx_bytes": None, "net_tx_bytes": None, "net_read_at": None}
    from panel.ops.ssh_manager import portscan as _ps   # at call time: portscan imports this module
    acc = {"GJA": {}, "GJB": {}, "ram": {}, "procs": {}, "up": {}, "ports": _ps.Listening(), "cpu": [],
           "ports_read": False}
    _parse_tagged(out, _HOST_SAMPLE_LINES, host, acc)
    return host, acc


def _cpu_sample(a, b, m):
    """Set m["cpu_percent"] from two /proc/stat `cpu` samples; returns the jiffies between them."""
    idle, total_delta = b[3] - a[3], sum(b) - sum(a)
    if total_delta > 0:
        m["cpu_percent"] = round((1 - idle / total_delta) * 100, 1)
    return total_delta


def _ram_disk_percent(m):
    """Fill m's ram_percent and disk_percent from the byte counts, where there is a total."""
    if m["ram_total"]:
        m["ram_percent"] = round(m["ram_used"] / m["ram_total"] * 100, 1)
    if m["disk_total"]:
        m["disk_percent"] = round(m["disk_used"] / m["disk_total"] * 100, 1)


def _host_users(acc, host, total_delta):
    """{username: that user's game figures} for every user any per-user sampler reported."""
    gja, gjb, ram, procs, up = acc["GJA"], acc["GJB"], acc["ram"], acc["procs"], acc["up"]
    users = {}
    for name in set(gja) | set(gjb) | set(ram) | set(up):
        ram_mb = int(ram.get(name, 0) / 1024)
        cpu = 0.0
        if name in gja and name in gjb and total_delta > 0:
            cpu = round(max(0, gjb[name] - gja[name]) / total_delta * 100, 1)
        users[name] = {"game_cpu_percent": cpu, "game_ram_mb": ram_mb,
                       "game_procs": procs.get(name, 0), "game_uptime_secs": up.get(name, 0),
                       "game_ram_percent": (round(ram_mb * 1024 * 1024 / host["ram_total"] * 100, 1)
                                            if host["ram_total"] else 0.0)}
    return users


def server_live_metrics(server, short_name=None, game_port=None, force=False, max_age=None, game_type=None):
    """One-round-trip live metrics for polling.

    Reports both whole-VPS figures (CPU%% via /proc/stat delta, RAM, disk, load, uptime) AND — when
    a game user is given — that GAME's own CPU%%, RAM, process count and uptime, plus a
    port-listening online check. Per-game CPU is sampled by diffing the game processes' utime+stime
    jiffies across the same 0.25s window as the VPS CPU sample, expressed as a share of total
    machine capacity (same basis as cpu_percent). Kept to a single SSH command for speed, and cached
    for a couple of seconds so two open tabs/viewers of one server don't each run the sample.

    `max_age`: answer from a sample taken up to that many seconds ago instead (the /stats poll shares
    one sample per poll period between its viewers). Without it, _LIVE_METRICS_TTL.

    `game_type`: port_open also counts the ports that game listens on instead of its own
    (portscan.listen_ports), the same rule the host scan applies. Not in the cache key: one server's
    row has one game type, and every caller passes it.
    """
    _now = time.time()
    _ck = (getattr(server, "id", None), short_name, game_port)
    _hit = None if force else _live_hit(_ck, _now, max_age)
    if _hit is not None:
        return _hit
    # Re-validated HERE, like run_as_game_user, send_console_command and _rewrite_crontab: both
    # values below are interpolated into the shell command unquoted, and GameServer's @validates
    # fires on assignment only — never on a row loaded from the database, so a row written before
    # the validator existed or restored from a tampered backup reaches this code unchecked. This
    # one runs by itself on every dashboard and status poll, as server.username (root on most
    # remotes). A name that fails is dropped rather than refused: the host's own figures are
    # still worth reporting, and the game's read as zero instead of as a command.
    if short_name and not _SAFE_GAME_IDENT.match(str(short_name)):
        _log.warning("live metrics: refusing to interpolate game user %r", short_name)
        short_name = None
    if game_port:
        try:
            game_port = int(game_port)
        except (TypeError, ValueError, OverflowError):   # a REAL inf port row: int() overflows
            _log.warning("live metrics: refusing to interpolate game port %r", game_port)
            game_port = None
    # No sudo: every part of this reads world-readable state — /proc/stat, /proc/loadavg,
    # /proc/uptime, free, df, nproc, `ps -u <user>` and a listening-socket count. It was asking for
    # root it never needed, and on the panel's own host that was a local sudo call on every poll.
    # One sample at a time per server: two viewers whose polls arrive together (two tabs opened at
    # once poll in step) both missed the cache while the first sample was still running. The second
    # now waits for it and is answered from it.
    with _live_lock(_ck):
        _hit = None if force else _live_hit(_ck, _now, max_age)
        if _hit is not None:
            return _hit
        out, _, _ = run_command(server, _game_sample_cmd(short_name, game_port, game_type), timeout=15, sudo=False)
        m = _parse_game_sample(out)
        if out:   # cache a real read only (an empty result == SSH blip; don't pin stale zeros)
            _live_metrics_cache[_ck] = (_now + _LIVE_METRICS_TTL, m)
    return m


_live_locks = register_remote_cache({})   # same keys as _live_metrics_cache -> its sample's lock
_live_locks_guard = threading.Lock()


def _live_lock(ck):
    """The lock one server's live sample is taken under."""
    with _live_locks_guard:
        return _live_locks.setdefault(ck, threading.Lock())


def _live_hit(ck, now, max_age):
    """The cached sample for `ck` if it is young enough (max_age, else _LIVE_METRICS_TTL), else None.

    The entry holds its expiry; the sample was taken _LIVE_METRICS_TTL before that.
    """
    hit = _live_metrics_cache.get(ck)
    if hit and hit[0] + ((max_age or _LIVE_METRICS_TTL) - _LIVE_METRICS_TTL) > now:
        return hit[1]
    return None


# The one game's processes as `pid rss etimes`, from ONE ps (see _HOST_SAMPLE_AWK): their
# jiffies on both sides of the 0.25 s window, their RSS and count, and the oldest one's age. It was
# four `ps -u` runs and an awk per process for each jiffies pass. b[12]+b[13] (_STAT_JIFFIES_EXPR),
# NOT b[13]+b[14]: awk's split(s, b, " ") drops the leading blank, so after the comm b[1] is STATE —
# which puts utime at 12 and stime at 13. The old indices summed stime + CUTIME, and a game server
# reported ~0% CPU however hard it worked. No process at all prints GJA 0, GAMERAM 0 0 and GUP 0.
_GAME_SAMPLE_AWK = (
    '{ g[$1] = "x"; r += $2; c++; if ($3 > m) m = $3 } '
    'END { ' + _AWK_CPU_LINE + _awk_jiffies("g", "s") + 'print "GJA", s["x"] + 0; '
    'system("sleep 0.25"); ' + _AWK_CPU_LINE + _awk_jiffies("g", "t") + 'print "GJB", t["x"] + 0; '
    'print "GAMERAM", r + 0, c + 0; print "GUP", m + 0 }'
)


def _game_sample_cmd(short_name, game_port, game_type=None):
    """server_live_metrics' one command; `short_name` and `game_port` are already validated.

    PORT counts the listening sockets on any of the ports `game_type` may listen on for `game_port`
    (portscan.listen_ports), so above 0 means the game is up by the same rule as game_port_listening.
    """
    if short_name:
        parts = [f"ps -u {short_name} -o pid=,rss=,etimes= 2>/dev/null | awk '{_GAME_SAMPLE_AWK}'"]
    else:
        parts = ["grep '^cpu ' /proc/stat", "sleep 0.25", "grep '^cpu ' /proc/stat"]
    parts += [
        "LC_ALL=C free -b | awk '/Mem:/{print \"MEM\",$2,$3}'",
        "awk '{print \"LOAD\",$1,$2,$3}' /proc/loadavg",
        "df -B1 / | tail -1 | awk '{print \"DISK\",$2,$3}'",
        "echo CORES $(nproc)",
        "echo UPTIME $(awk '{print int($1)}' /proc/uptime)",
    ]
    if game_port:
        from panel.ops.ssh_manager import portscan as _ps   # at call time: portscan imports this module
        match = " or ".join(f"sport = :{int(p)}" for p in _ps.listen_ports(game_type, game_port))
        own = f"$(id -u {short_name} 2>/dev/null)" if short_name else ""
        parts.append(f"ss -H -ltnue '( {match} )' 2>/dev/null | awk -v u=\"{own}\" '{_OWN_PORT_AWK}'")
    return " ; ".join(parts)


# server_live_metrics' PORT line: the listening sockets on the game's ports that are ITS account's. `ss -e` prints a
# socket's owner as uid:<n> (root's, uid 0, not at all). Another account's socket on the same number (another
# server's query socket on UDP 25565 beside a Minecraft server's TCP 25565) is not this game running: it made a
# stopped server read as running, and the panel refused to start it. When no socket on those ports names an owner
# (root's only, or an `ss` without -e), every one counts, as before; so does every one when the account is unknown.
_OWN_PORT_AWK = ('{ o = ""; for (i = 6; i <= NF; i++) if ($i ~ /^uid:/) o = substr($i, 5); t++; '
                 'if (o != "") k = 1; if (o == u) m++ } END { print "PORT", (u == "" || !k) ? t + 0 : m + 0 }')


def _gs_cpu(f, _m, acc):
    if len(f) >= 8:
        acc["cpu"].append([int(x) for x in f[1:8]])


def _gs_jiffies(f, _m, acc):
    if len(f) >= 2:
        acc[f[0]] = int(f[1]) if f[1].lstrip("-").isdecimal() else 0     # f[0] is GJA or GJB


def _gs_cores(f, m, _acc):
    m["cores"] = int(f[1]) if len(f) > 1 and f[1].isdecimal() else 1


def _gs_uptime(f, m, _acc):
    m["uptime_secs"] = int(f[1]) if len(f) > 1 and f[1].isdecimal() else 0


def _gs_gameram(f, m, _acc):
    if len(f) >= 3:
        m["game_ram_mb"] = int(int(f[1]) / 1024)
        m["game_procs"] = int(f[2])


def _gs_gup(f, m, _acc):
    m["game_uptime_secs"] = int(f[1]) if len(f) > 1 and f[1].isdecimal() else 0


def _gs_port(f, m, _acc):
    m["port_open"] = len(f) > 1 and f[1].isdecimal() and int(f[1]) > 0


_GAME_SAMPLE_LINES = {
    "cpu": _gs_cpu, "GJA": _gs_jiffies, "GJB": _gs_jiffies, "MEM": _put_mem, "LOAD": _put_load,
    "DISK": _put_disk, "CORES": _gs_cores, "UPTIME": _gs_uptime, "GAMERAM": _gs_gameram,
    "GUP": _gs_gup, "PORT": _gs_port,
}


def _parse_game_sample(out):
    """server_live_metrics' figures from its command's output."""
    m = {"cpu_percent": 0.0, "ram_used": 0, "ram_total": 0, "ram_percent": 0.0,
         "disk_used": 0, "disk_total": 0, "disk_percent": 0.0, "load": [0, 0, 0],
         "cores": 1, "uptime_secs": 0, "game_ram_mb": 0, "game_procs": 0,
         "game_cpu_percent": 0.0, "game_uptime_secs": 0, "port_open": False}
    acc = {"cpu": [], "GJA": None, "GJB": None}
    _parse_tagged(out, _GAME_SAMPLE_LINES, m, acc)
    cpu_lines, gja, gjb = acc["cpu"], acc["GJA"], acc["GJB"]
    total_delta = _cpu_sample(cpu_lines[0], cpu_lines[1], m) if len(cpu_lines) >= 2 else 0
    if gja is not None and gjb is not None and total_delta > 0:
        m["game_cpu_percent"] = round(max(0, gjb - gja) / total_delta * 100, 1)
    if m["ram_total"]:
        m["ram_percent"] = round(m["ram_used"] / m["ram_total"] * 100, 1)
        m["game_ram_percent"] = round(m["game_ram_mb"] * 1024 * 1024 / m["ram_total"] * 100, 1)
    if m["disk_total"]:
        m["disk_percent"] = round(m["disk_used"] / m["disk_total"] * 100, 1)
    return m


# A remote host page's live read diffs /proc/stat against the previous poll's, with no 0.25 s window
# on a steady poll (panel/ops/live_read.py says when).
_remote_cpu_prev = register_remote_cache({})   # remote id -> (when, {cpuN: jiffies}) of its last read


def _remote_live_read(server):
    """(sections, rc) of one live read of a remote: the previous poll's CPU read as A when it is usable."""
    rid = getattr(server, "id", None)
    now = time.time()
    prev = _remote_cpu_prev.get(rid) if rid is not None else None
    age = now - prev[0] if prev else None
    steady = _live.steady(age)
    # sudo=False: everything read here is world-readable, and the default (the row's sudo_enabled)
    # made this poll a `sudo bash -c` on a remote, failing outright where sudo wants a password.
    out, _, rc = run_command(server, _live.ONE_READ if steady else _live.TWO_READS, timeout=12, sudo=False)
    acc = _live.parse_sections(out)
    if steady:
        acc["A"] = prev[1]
    if _live.keep_read(rid, acc, age):
        _remote_cpu_prev[rid] = (now, acc["B"])
    return acc, rc


def remote_live_metrics(server):
    """Per-core + overall CPU%% and RAM/swap for a server.

    In the SAME shape as system_ops.live_metrics() — so the remote management page can reuse the
    Panel Server's live bar graphs. One SSH round trip (/proc/stat, diffed against the previous
    poll's, + /proc/meminfo; see _remote_live_read). For the local machine, delegates to system_ops.
    """
    if is_local_server(server):
        try:
            from panel.ops import system_ops
            return system_ops.live_metrics()
        except Exception:
            _log.debug("remote_live_metrics: ignored non-fatal error", exc_info=True)
    acc, _lm_rc = _remote_live_read(server)
    A, B, mem = acc["A"], acc["B"], acc["MEM"]
    disk_total, disk_used = acc["disk"]
    cores = [_live.cpu_pct(A, B, n) for n in _live.core_names(A)]
    ram_total = mem.get("MemTotal", 0)
    ram_used = ram_total - mem.get("MemAvailable", 0)
    swap_total = mem.get("SwapTotal", 0)
    swap_used = swap_total - mem.get("SwapFree", 0)
    # read_ok, because every number below is 0 when NOTHING was read: run_command returns
    # ("", "...timed out", -1) rather than raising, "".splitlines() is empty, and the dict comes
    # back cpu 0%, 0 cores, RAM 0 of 0 — an idle, healthy-looking host that is in fact
    # unreachable. remote_uptime beside this already carries the same flag for the same reason
    # ("don't cache a failed/empty read"); this one had no way to say it.
    #
    # The test is the two readings the whole dict is derived from: a CPU sample in BOTH /proc/stat
    # passes, and a MemTotal. A host that answered has them; nothing else produces them.
    read_ok = bool(_lm_rc == 0 and "cpu" in A and "cpu" in B and ram_total)
    return {
        "read_ok": read_ok,
        "cpu_overall": _live.cpu_pct(A, B, "cpu"),
        "cpu_cores": cores,
        "core_count": len(cores),
        "ram_used": ram_used, "ram_total": ram_total,
        "ram_percent": _share(ram_used, ram_total),
        "swap_used": swap_used, "swap_total": swap_total,
        "swap_percent": _share(swap_used, swap_total),
        "disk_used": disk_used, "disk_total": disk_total,
        "disk_percent": _share(disk_used, disk_total),
    }


def _share(used, total):
    """`used` as a percentage of `total`, to one place — 0 (an int, as it always was) for no total."""
    return round(used / total * 100, 1) if total else 0


# Drops the one line whose content — leading and trailing whitespace ignored — equals
# $CRON_DROP. Through ENVIRON, not `-v`: awk expands backslash escapes in a `-v` value, and a
# cron command may legitimately contain one.
#
# The FIRST such line only, and exit 3 when there is none. The `raw` an edit or delete names is
# the line as the page listed it, and the line may have changed since (another viewer's edit, a
# toggle, the daily in-place upgrade, a port move): the filter then dropped nothing and exited 0,
# so delete answered "Deleted" having removed nothing and update appended its line beside the
# old one — two schedules. And every line equal to `raw` went, so deleting one of two identical
# tasks removed both.
_CRON_DROP_AWK = (
    'LC_ALL=C awk \'BEGIN{w=ENVIRON["CRON_DROP"]} '
    '{t=$0; gsub(/^[ \\t]+|[ \\t]+$/,"",t); if (t==w && !d) d=1; else print} '
    'END{exit (d ? 0 : 3)}\' '
)
# _rewrite_crontab's answer when `drop_line` matched no line: nothing was installed. A machine code,
# not a sentence: every drop_line caller turns it into the viewer's message (cron._r16b_dropped).
CRON_DROP_GONE = "drop_line_gone"


# Scheduled Tasks' last-run times read from cron's journal, per (host id, account): {key: (monotonic
# time, the commands it was read for, {command: epoch})}. cron.list_cron_jobs fills it; every crontab
# write below drops the account's entry.
CRON_TIMES = {}


def _rewrite_crontab(server, user, grep_args, add_lines, extra_pre="", drop_line=None):
    """Reliably rewrite `user`'s crontab.

    Keep every existing line except those matched by `grep_args` (arguments passed to grep, already
    quoted, e.g. "-vF <pat>"; empty keeps all), then append `add_lines`.

    Installs via `crontab -u user FILE` (a tempfile) instead of piping the new
    content to `crontab -u user -`. The stdin-pipe form is unreliable under
    eventlet's green subprocess — the shell can be reaped before crontab finishes
    reading stdin, so the write silently no-ops while returncode stays 0 — whereas
    reads and file-argument installs work correctly. `extra_pre` runs first (used
    to clean up flag files).

    `drop_line` removes one line by its content IGNORING LEADING AND TRAILING WHITESPACE, which is
    what the cron editor needs and what `grep -vxF` could not give it. Every transport returns
    `out.strip()` — the whole listing as one blob — so the FIRST line of a crontab comes back
    without its indentation, and indentation is legal and common in a hand-edited crontab. That
    stripped text is the `raw` the panel hands the browser, and the browser hands it back as the
    identity to delete or update; a whole-line fixed-string match then missed the real line.
    delete_cron_job reported success and removed nothing, and update_cron_job appended its rewrite
    beside the original, so the job ran on two schedules. Compared through awk's ENVIRON rather
    than `-v`, because `-v` processes backslash escapes in the value and a cron command may
    contain one.
    """
    CRON_TIMES.pop((getattr(server, "id", None), user), None)
    env_pre, gone = "", ""
    # `filt_ok` is the highest exit status that still means the filter did its job: grep answers 1
    # when it selected no line (every line filtered out — a legitimate empty result), cat and awk
    # answer 0 and nothing else; a write error (ENOSPC) is 2 from grep and awk, 1 from cat.
    if drop_line is not None:
        env_pre = "CRON_DROP=%s; export CRON_DROP; " % _quote(str(drop_line).strip())
        filt, filt_ok = _CRON_DROP_AWK, 0
        # The line it names is not there (_CRON_DROP_AWK's exit 3): install nothing, and say so.
        gone = '[ $R -eq 3 ] && exit 3; '
    elif grep_args:
        # -a and the C locale: every byte is text. In a UTF-8 locale grep takes a crontab with one byte
        # that is not UTF-8 (a Latin-1 comment) for a binary file: it left that line out, said so on
        # stderr only and exited 0, and the crontab was installed without the operator's line.
        filt, filt_ok = f"LC_ALL=C grep -a {grep_args} ", 1
    else:
        filt, filt_ok = "cat ", 0
    appends = "".join(f'printf \'%s\\n\' {_quote(ln)} >> "$T" || exit 1; '
                      for ln in (add_lines or []))
    # Validated and quoted HERE, for the reason run_as_game_user spells out above: the model's
    # @validates hook fires on ASSIGNMENT and never on a row loaded from the database, so a row
    # written before that validator existed — or restored from a tampered backup — reaches this
    # function unchecked. It mattered more here than there: `user` went in UNQUOTED into a
    # pipeline that ran as ROOT, so `crontab -u <user>` was a root command-injection point one bad
    # row away. The pipeline now runs AS the account, through shell_as_game_user (below), which
    # refuses such a name too; this check is the function's own, refusing before the account's
    # crontab lock is even taken. Five cron routes reach this.
    if not game_idents_ok(user):
        _log.warning("refusing to rewrite a crontab for an unsafe account name")
        return False, "invalid account name"
    # No `-u`, and no root. `crontab -l` and `crontab <file>` run AS the account operate on that
    # account's own crontab, which is exactly what all five callers want — so this ran as ROOT for
    # no reason at all.
    # EVERY STEP BEFORE THE INSTALL IS CHECKED, and a failed one installs nothing.
    #
    # This was `T=$(mktemp); crontab -l 2>/dev/null | filter > "$T"; printf … >> "$T"; crontab "$T"`
    # with no pipefail and no check on any write. A `crontab -l` that FAILED (a timeout under a
    # loaded cron daemon, a PAM refusal) looked exactly like "no crontab" once stderr was thrown
    # away, and a write that failed (/tmp full, mktemp refused, so "$T" was empty and the
    # redirection went nowhere) left a short or empty file — which `crontab "$T"` then installed as
    # the account's WHOLE crontab and reported success. Every job on the account, the operator's
    # own included, gone from a toggle of Autostart.
    #
    # Now: the listing's stderr is kept, and a non-zero `crontab -l` is accepted only when it says
    # "no crontab for" (what `crontab -l` prints for an account that genuinely has none, the same
    # marker cron.list_cron_jobs reads); the filter runs from the saved listing, where grep's exit
    # 1 means "every line filtered out" and only 2 is a failure; each append is checked. The
    # tempfiles go whatever happens (the trap).
    pipeline = (
        f'{env_pre}{extra_pre}'
        'L=$(mktemp) || exit 1; T=$(mktemp) || { rm -f "$L"; exit 1; }; '
        "trap 'rm -f \"$L\" \"$T\"' EXIT; "
        'E=$(crontab -l 2>&1 >"$L") || case "$E" in '
        '*"no crontab for"*) : >"$L" || exit 1 ;; '
        '*) printf "could not read the crontab: %s\\n" "$E" >&2; exit 1 ;; esac; '
        f'{filt}<"$L" >"$T"; R=$?; {gone}'
        f'[ $R -le {filt_ok} ] || {{ echo "could not filter the crontab" >&2; exit 1; }}; '
        f'{appends}crontab "$T"'
    )
    # It WAS a hand-built `sudo bash -c …` passed with sudo=False — the exact shape SECURITY.md
    # records as gone ("_sudo_sh | 0 — the route is gone"), and invisible to all three escalation
    # ratchets: one counts calls to a function named _sudo_sh, one counts the sudo=True keyword,
    # and one looks for an argv list starting with "sudo". This was none of those.
    #
    # Dropping it to the game user removes that root escalation outright, and is also what makes
    # cron work on a narrow-grant host: there the panel reaches root only by running the helper,
    # so the old form was refused and every cron write — autostart, scheduled restarts, backup
    # schedules — failed. Measured on a test host, as the panel user:
    #     sudo -n bash -c 'crontab -u gmodserver -l'  -> sudo: a password is required
    #     sudo -n -u gmodserver crontab -l            -> the crontab, and `crontab <file>` wrote it
    #
    # It stays a shell pipeline because `crontab -l | filter > tmp; crontab tmp` is genuinely a
    # pipeline, but every value interpolated into it is validated and quoted.
    #
    # Under the account's crontab_lock: this replaces the whole crontab, so two rewrites that
    # overlap lose whichever wrote first (see _host_locks).
    with crontab_lock(server, user):
        out, err, rc = shell_as_game_user(server, user, pipeline, timeout=20)
    if drop_line is not None and rc == 3:
        return False, CRON_DROP_GONE
    return rc == 0, (err or out or "")


def set_autostart(server, user, enabled, selfname=None):
    """Enable/disable autostart via LinuxGSM's `monitor` cron (every 5 min).

    NOT a `@reboot ... start` line.

    `monitor` keeps a server in its INTENDED state: `start` writes a persistent lockfile and
    `stop` removes it, so monitor brings back one that should be running — including after a
    reboot, since the lockfile survives — and leaves a deliberately-stopped server (no lockfile)
    down. A `@reboot start` would instead force-start even a server the operator had stopped, so
    we no longer use it and strip any legacy one. Enabling ensures the monitor line exists;
    disabling removes it.
    """
    selfname = selfname or user
    # The script name goes into the crontab LINE, which cron runs through /bin/sh as the account:
    # _rewrite_crontab checks the account, and only the caller knows what the line names.
    if not game_idents_ok(user, selfname):
        return False, GAME_ACCOUNT_REFUSED[1]
    # `cd /home/<u> && ./<s> monitor` — cron.lgc_cron_core says why that form.
    monitor_line = (f"*/5 * * * * "
                    f"{cron._record_managed_cmd(user, cron.lgc_cron_core(user, selfname, 'monitor'))}")
    add = [monitor_line] if enabled else []
    # Strip any existing monitor line (either form) AND any legacy '@reboot ... start' autostart
    # line in one pass, then re-add monitor when enabling.
    remove_re = f"({cron.lgc_cron_cmd_ere(user, selfname, 'monitor|m')}|@reboot .*{selfname} start)"
    return _rewrite_crontab(server, user, f"-vE {_quote(remove_re)}", add)


# install_game_cron's schedule for each maintenance command (cron.LGC_CRON_CMDS).
_LG265_MAINT_SCHEDULE = {"monitor": "*/5 * * * *", "mods-update": "0 5 * * *", "update": "15 5 * * *",
                         "update-lgsm": "30 5 * * 0"}


def _lg265_maint_line(user, selfname, cmd):
    """The crontab line install_game_cron writes for maintenance command `cmd`."""
    # Record each maintenance run's exit code + output (keeps the command visible so the
    # managed-line grep still matches), so the panel can show update/monitor success. Run as
    # `cd /home/<u> && ./<s> <cmd>`, the form every LinuxGSM monitor sees (cron.lgc_cron_core).
    return "%s %s" % (_LG265_MAINT_SCHEDULE[cmd],
                      cron._record_managed_cmd(user, cron.lgc_cron_core(user, selfname, cmd)))


def add_maintenance_cron(server, user, selfname, cmds):
    """Schedule maintenance commands a game's LinuxGSM newly offers, leaving every other line as it is.

    For a command list that GAINED `cmds` (an account update-lgsm moved to a release with more: v26.5.0
    gave QuakeWorld `update`). Not install_game_cron again: that rewrites every maintenance line,
    so it would undo an operator's own schedule and put `monitor` back on a server whose Autostart
    was switched off. `monitor` is never added here for the same reason. -> (ok, message).
    """
    if not game_idents_ok(user, selfname):
        return False, GAME_ACCOUNT_REFUSED[1]
    want = [c for c in cron.LGC_CRON_CMDS if c in set(cmds or ()) and c != "monitor"]
    if cron._lgc_retired(selfname) and "update-lgsm" in want:
        want.remove("update-lgsm")
    if not want:
        return True, "no maintenance commands to schedule"
    remove_re = cron.lgc_cron_cmd_ere(user, selfname, "|".join(want))
    return _rewrite_crontab(server, user, f"-vE {_quote(remove_re)}",
                            [_lg265_maint_line(user, selfname, c) for c in want])


def install_game_cron(server, user, selfname=None, supported=None):
    """Set up LinuxGSM maintenance cron for a game instance.

    Only for the commands that game supports. Also strips any legacy '@reboot ... start' line —
    autostart is now the monitor cron below (see set_autostart), which respects the server's
    intended state. Idempotent.
      monitor      every 5 min   (autostart + restart if crashed)
      mods-update  daily 05:00   (before update)
      update       daily 05:15
      update-lgsm  weekly Sun 05:30
    """
    selfname = selfname or user
    if not game_idents_ok(user, selfname):      # the lines below name the script; see set_autostart
        return False, GAME_ACCOUNT_REFUSED[1]
    supported = set(supported or ())
    # A game LinuxGSM retired: its update-lgsm can only fail (lgsm_data.RETIRED_GAMES), every week.
    if cron._lgc_retired(selfname):
        supported.discard("update-lgsm")

    lines = [_lg265_maint_line(user, selfname, c) for c in cron.LGC_CRON_CMDS if c in supported]
    if not lines:
        return True, "no maintenance commands to schedule"

    remove_re = (f"({cron.lgc_cron_cmd_ere(user, selfname, 'monitor|mods-update|update|update-lgsm')}"
                 f"|@reboot .*{selfname} start)")
    return _rewrite_crontab(server, user, f"-vE {_quote(remove_re)}", lines)


# Panel game_type -> gamedig query type (best effort). Unmapped games skip the
# player check and just restart at the daily time.
#
# Every value is a game id of the gamedig the panel installs (tools/gamedig/package-lock.json pins
# 5.3.3; its lib/games.js keys). gamedig 5 renamed several games and keeps the old name only as an
# `old_id`, which it resolves ONLY with --checkOldIDs — a flag the panel never passes. So "cs16",
# "cs2", "tf2", "hl2dm", "left4dead2" and "cod4" answered {"error":"Invalid game: …"} to every
# query, and "minecraftpe" was no id at all: nine game types fell back to LinuxGSM's own query for
# player counts, and their daily restart-when-empty check could never see an empty server. A unit
# check holds every value to the pinned version's list (tests/unit/gamedig_game_ids.txt).
#
# Every KEY is a LinuxGSM shortname (held to tests/unit/lgsm_shortnames.txt). "left4dead2",
# "insurgency", "valheim", "7d2d", "mcbe" and "mumble" were keys and match no LinuxGSM game, and
# Velocity was keyed "vmc" where LinuxGSM's shortname is "vpmc", so a Velocity proxy got no query.
GAMEDIG_TYPE = {
    "gmod": "garrysmod", "cs": "counterstrike16", "css": "css", "cs2": "counterstrike2",
    "tf2": "teamfortress2",
    "hl2dm": "hl2d", "dods": "dods", "l4d2": "l4d2",
    "ins": "insurgency", "rust": "rust",
    "vh": "valheim", "pz": "projectzomboid",
    "sdtd": "sdtd",
    # Minecraft: Java editions (vanilla + Paper/Velocity/Waterfall, which answer Server List Ping)
    # use "minecraft"; Bedrock uses "mbe" (gamedig 5's "Minecraft: Bedrock Edition"). This is what
    # yields count AND max-players (Minecraft keeps max in server.properties, not the LinuxGSM
    # config, so the config-fallback can't see it).
    "mc": "minecraft", "pmc": "minecraft", "vpmc": "minecraft", "wmc": "minecraft",
    "mcb": "mbe",
    "squad": "squad", "arma3": "arma3",
    # Call of Duty family — gamedig CAN query these, so the player count (restart/backup guards +
    # daily-restart-when-empty) works for them too. Call of Duty 4 is "cod4mw" in gamedig 5.
    "cod": "cod", "coduo": "coduo", "cod2": "cod2", "cod4": "cod4mw", "codwaw": "codwaw",
}

# How many PEOPLE a gamedig reply says are on — the one jq expression every player-count reader
# (cron.player_count, player_slots, player_count_via_lgsm_query, game._gamedig_player_list and the
# hourly restart check) counts with.
#
# Not `.players|length` alone. gamedig's own README says `players` "could be of a different length
# compared to numplayers", and for several protocols it is EMPTY whoever is on: Minecraft
# Bedrock's RakNet ping carries only the counts (protocols/minecraftbedrock.js sets numplayers and
# maxplayers, never players: `--type mbe` against a responder advertising 7 of 10 printed
# {"numplayers":7,"players":[],…}); a Java server with hide-online-players sends no sample, and the
# sample stops at 12 anyway; a Source server that does not answer A2S_PLAYER (CS2 without a
# plugin, CS:GO without host_players_show 2) leaves it empty too. Counted by the list alone, every
# one of those read as a confident 0, and 0 is what restart-when-empty, a queued restart and the
# reboot confirm all act on as "nobody is on".
#
# numplayers is the server's own count. For Source it includes bots, which gamedig reports as
# raw.numbots and moves into `bots` when it can tell them apart — so it is taken less whichever of
# those is larger. The answer is the LARGER of that and the list's length: the one wrong answer
# that costs anything is a 0 that is not one. `numbers`/`arrays` drop a field of the wrong type
# instead of failing the whole filter, so a reply without numplayers counts by its list, as before.
GAMEDIG_HUMANS_JQ = ('([(.players|length), ((.numplayers|numbers) - '
                     '([(.bots|arrays|length), (.raw.numbots?|numbers)] | max // 0))] | max)')


# Registered: a deleted host's id can be reused (a table id_sequence.py could not rebuild), and
# this decides where a player query is SENT — so a
# stale entry points the new host's queries at the old machine. See register_remote_cache.
_gamedig_host_cache = register_remote_cache({})   # {remote_id: (expiry_ts, ip)}
_GAMEDIG_HOST_TTL = 3600


def _gamedig_host(server):
    """The address to point gamedig at for a game on `server` (a remote).

    A Source-engine server replies to an A2S query FROM the host's real IP, so a query sent to
    127.0.0.1 comes back from a different source address and gamedig discards it ('Failed all
    attempts') even though the server is up and answering fine on its real IP. So query the host's
    primary (default-route) IP — a 0.0.0.0-bound server answers there. Cached per remote for an
    hour; falls back to 127.0.0.1 when the IP can't be resolved (so any host where loopback does
    answer keeps working). Never raises.
    """
    rid = getattr(server, "id", None)
    now = time.time()
    hit = _gamedig_host_cache.get(rid)
    if hit and hit[0] > now:
        return hit[1]
    ip = "127.0.0.1"
    try:
        out, _, _ = run_command(
            server,
            "ip route get 1.1.1.1 2>/dev/null | awk 'NR==1{for(i=1;i<=NF;i++)if($i==\"src\")print $(i+1)}'",
            timeout=8, sudo=False)
        cand = (out or "").strip()
        if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}\Z", cand):
            ip = cand
    except Exception:
        _log.debug("gamedig-host: default-route IP lookup failed", exc_info=True)
    if rid is not None and ip != "127.0.0.1":
        _gamedig_host_cache[rid] = (now + _GAMEDIG_HOST_TTL, ip)
    return ip


# The PATH the hourly restart-when-empty check looks gamedig up on. A crontab with no PATH= line of
# its own runs with cron's compiled-in default, /usr/bin:/bin (read out of /usr/sbin/cron on the
# test host, Ubuntu 24.04's cron 3.0pl1-184ubuntu2). Where npm puts a global gamedig depends on
# which npm it was: NodeSource's has prefix /usr, so /usr/bin/gamedig, which cron finds; Debian and
# Ubuntu's own npm is configured prefix=/usr/local (debian/npmrc, installed as
# /usr/share/nodejs/npm/npmrc), so /usr/local/bin/gamedig, which cron does NOT. Every host whose
# Node came from Ubuntu — install.sh's distro path on 24.04 and 26.04, and a remote that already
# had Ubuntu's Node 18+ when it was prepared — therefore ran `gamedig: not found` every hour, P
# stayed empty, and `[ "$P" = 0 ]` never held: the daily restart waited for an empty server
# forever. The player readers never saw it: they run gamedig through `sudo -u <user>`, and
# Ubuntu's sudoers sets a secure_path listing /usr/local/bin (classic sudo and sudo-rs both apply
# it). On the test host (NodeSource Node, /usr/bin/gamedig) the line counted 0 under cron's env.
# (gamedig is no longer an npm global: install-gamedig.sh links /usr/local/bin/gamedig AND
# /usr/bin/gamedig to its pinned tree, so lines that predate this PATH find it too. This stays, so
# the check does not depend on that link.)
#
# Set INSIDE the command substitution, so it reaches gamedig, jq and gamedig's `env node` and
# nothing else: the restart itself still runs with the environment cron gave it. /usr/local/bin
# first, the order sudo's secure_path uses, so this check and the player readers pick the same
# gamedig on a host that somehow has both.
CRON_TOOL_PATH = "/usr/local/bin:/usr/bin:/bin"
# What set_daily_restart wrote before, and what it writes now. cron.upgrade_managed_cron_tracking
# rewrites a line in any of set_daily_restart's own historical shapes whole, to
# daily_restart_check_cmd; a restart line it does not recognise (one an operator has edited) only
# has this one call swapped for the other, in place.
GAMEDIG_CRON_BARE = "P=$(gamedig "


def gamedig_cron_call():
    """The start of the hourly check's player query: `P=$(PATH=...; gamedig `."""
    return "P=$(PATH=%s; gamedig " % CRON_TOOL_PATH


def set_daily_restart(server, user, selfname=None, game_type=None, port=None, enabled=True,
                      at=(5, 0), query_type=None):
    """Enable/disable a daily restart that only fires when the server is EMPTY.

    A daily cron sets a 'restart-pending' flag; an hourly cron checks the player
    count (via gamedig) and restarts + clears the flag once it hits 0. So if players
    are on at the daily time, it waits and rechecks each hour until they leave.

    `at` is (hour, minute) in the HOST's local time, because that is the clock cron reads — the
    caller converts from whatever the operator entered. It used to be a hardcoded 05:00, which
    on a VPS bootstrapped to UTC (the panel's own default) meant 23:00 for someone in US Central,
    with no time shown anywhere in the UI to notice it by.
    """
    hour, minute = int(at[0]) % 24, int(at[1]) % 60
    selfname = selfname or user
    if not game_idents_ok(user, selfname):      # the lines below name the script; see set_autostart
        return False, GAME_ACCOUNT_REFUSED[1]
    # The port goes into the hourly cron line too (daily_restart_check_cmd), which /bin/sh runs as
    # the account. GameServer.port is an INTEGER column, but SQLite stores whatever a row was
    # written with, and a LOADED row is never checked — so text there was text in the crontab.
    try:
        port = cron_port(port)
    except ValueError:
        _log.warning("daily restart: refusing a port that is not a number: %r", str(port)[:40])
        return False, "invalid port"
    flag = f"/home/{user}/.restart-pending"
    # The per-server query-type override first, as every player read resolves it
    # (cron._gamedig_type): the map alone has no type for a game queryable only through the
    # override, and the check below was then the unconditional `if true`, restarting the server
    # daily whoever was playing.
    gdtype = cron._gamedig_type(game_type, query_type)
    # Crontab-only (no separate script file — file writes inside a `sudo bash -c`
    # pipeline misbehave under eventlet's green subprocess; crontab-only works).
    #   daily <hour>:<minute>: set the "pending" flag
    #   hourly :10           : if flag set and server empty (gamedig), restart + clear flag
    # The game type picks Minecraft Bedrock's console-log count (bedrock.bedrock_restart_check). Its
    # address is still looked up (cached): a Bedrock line too long for cron keeps the gamedig query.
    check_cmd = daily_restart_check_cmd(user, selfname, gdtype, _gamedig_host(server) if (gdtype and port) else None,
                                        port, game_type)
    touch_line = f"{minute} {hour} * * * {cron._record_managed_cmd(user, f'touch {flag}')}"
    check_line = f"10 * * * * {check_cmd}"
    # Both lines contain the flag path — strip by that to remove/rebuild idempotently.
    grep_args = f"-vF {_quote(flag)}"
    if enabled:
        return _rewrite_crontab(server, user, grep_args, [touch_line, check_line])
    return _rewrite_crontab(server, user, grep_args, [], extra_pre=f"rm -f {flag}; ")


def cron_port(port):
    """`port` as the number a cron or shell line may carry.

    None when unset, else int(port) — the cast every gamedig reader in cron.py already makes. Raises
    ValueError for anything int() refuses ("25565; <cmd>; true"), and for a bool or a fractional
    float, which int() would quietly turn into some other number.
    """
    if port is None or port == "":
        return None
    if isinstance(port, bool) or (isinstance(port, float) and not port.is_integer()):
        raise ValueError("not a port number")
    try:
        return int(port)
    except (TypeError, ValueError):
        raise ValueError("not a port number") from None


def _r20b_query_port(port):
    """`port` as the int a gamedig read may query, or None when there is none to query.

    cron_port's rules (a bool, a fractional float, text that is not a number: refused), with the
    refusal read as "no port" instead of raised. Every gamedig reader is documented "never raises"
    or best-effort, and each built its command with a bare `int(port)`: a GameServer row whose port
    column holds REAL infinity (a hand-edited or restored database) raised OverflowError out of
    player_count — and through it out of a scheduled backup, every hour — instead of answering
    "unknown". The caller validates once, here, before it builds anything.
    """
    try:
        return cron_port(port)
    except ValueError:
        return None


def daily_restart_check_cmd(user, selfname, gdtype, host, port, game_type=None):
    """The hourly restart-when-empty check's COMMAND (no schedule).

    Exactly as set_daily_restart writes it for a server whose gamedig type is `gdtype`, queried at
    `host`:`port`. `host` is read only when there is a query to make (gdtype and port both set).

    The one place that line is spelled. set_daily_restart writes it, and
    cron.upgrade_managed_cron_tracking rewrites every older shape of it to this — so a line healed in
    place and one written by toggling the setting cannot drift apart. `game_type` "mcb" (Minecraft
    Bedrock) counts its console log instead, where that line fits cron (bedrock.py).
    """
    from panel.ops.ssh_manager import bedrock as _bedrock   # at call time: it imports this module
    if (line := _bedrock.bedrock_restart_check(game_type, user, selfname)):
        return line
    flag = f"/home/{user}/.restart-pending"
    # The player test is "did we COUNT zero", not "did we fail to count". gamedig writes its
    # failure to stdout as a JSON object ({"error":"Failed all 1 attempts"}), so `.players` is null
    # and jq reports the length of null as 0 — and the old condition,
    # `[ -z "$P" ] || [ "$P" = 0 ] || [ "$P" = null ]`, restarted on all three. Every way the query
    # could fail (packet loss, a world save stalling the query thread, a rate-limited Source server,
    # a firewalled query port, gamedig or jq not installed) therefore restarted a server full of
    # players, from an unattended hourly cron, and this is the one decision the feature exists to
    # avoid. `if … then … else empty end` makes jq print NOTHING unless it really saw a player
    # array, which is the same `ok:(.players|type=="array")` guard the three python-side readers in
    # cron.py use; the shell then only acts on an exact 0. And what it counts is GAMEDIG_HUMANS_JQ,
    # not the list's length: a Bedrock server answers with an empty list and numplayers 7.
    #
    # The no-query case stays unconditional, and that is not the same thing: when the panel knows
    # at cron-writing time that the game has no gamedig type or no port, there is no reading to
    # fail, and restarting at the daily time is the behaviour the operator asked for.
    if gdtype and port:
        # An int, or ValueError — never stored text in a line /bin/sh runs (set_daily_restart and
        # cron.upgrade_managed_cron_tracking refuse such a port before they get here).
        port = cron_port(port)
        jqf = 'if (.players|type=="array") then %s else empty end' % GAMEDIG_HUMANS_JQ
        # gamedig by the PATH above, not cron's: see CRON_TOOL_PATH.
        getp = (f"{gamedig_cron_call()}--type {gdtype} {host}:{port} 2>/dev/null "
                f"| jq -r {_quote(jqf)} 2>/dev/null); ")
        cond = '[ "$P" = 0 ]'
    else:
        getp, cond = "", "true"
    return (
        f"[ -f {flag} ] && {{ {getp}"
        f"if {cond}; then "
        f"/home/{user}/{selfname} restart >/dev/null 2>&1; rm -f {flag}; fi; }}"
    )
