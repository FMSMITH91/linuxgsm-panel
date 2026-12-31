"""The per-server cron manager and its run-history recorder.

Part of the SSH connection manager for remote LinuxGSM servers, which also supports local
execution for running on the panel's own machine (see the package docstring for how names
resolve across its submodules).
"""
import collections
import re
import subprocess  # nosec B404 - every call site below passes an argv LIST, never a shell string
import threading
from panel.core import i18n, terminal
import time
from panel.security import privileged as _priv
from panel.ops.ssh_manager import (_core, bedrock, files)  # noqa: E402,F401  (module objects: the
# reference resolves at CALL time, which is what keeps a stub on the definition site
# visible to every caller — see the package docstring.





# ── Generic per-server cron manager ──────────────────────────────────────────
# NOTHING is locked in the generic editor any more — the admin can edit or delete EVERY line, even the
# panel-installed ones (the LinuxGSM monitor/update jobs, the Autostart line, the daily-restart flag).
# The two toggle-backed lines stay safe because (a) _wrap_cron_command keeps them VISIBLE in the raw
# crontab, so the Autostart/daily-restart detection (which greps it) still works after a reschedule,
# and (b) their state is derived live from the crontab, so deleting one just reads back as "off".
# `_cron_role` gives them a non-blocking LABEL so the admin knows what a panel line is.

_CRON_FIELD = r"[-0-9*,/A-Za-z]+"
_CRON_SCHED_RE = re.compile(
    r"^(@(reboot|yearly|annually|monthly|weekly|daily|midnight|hourly)|"
    + r"\s+".join([_CRON_FIELD] * 5) + r")$"
)


def _cron_managed_patterns(user, selfname):
    """No cron line is locked any more — every entry is editable/deletable.

    See the block comment above. Kept as an (empty) hook so update/delete keep a harmless guard and
    a future 'lock this' need has a single place to wire it.
    """
    return []


def _cron_line_managed(line, user, selfname):
    return any(p in line for p in _cron_managed_patterns(user, selfname))


# The LinuxGSM commands the panel's own cron lines run, and the form they run them in.
#
# `cd /home/<u> && ./<s> <cmd>`, not `/home/<u>/<s> <cmd>`. LinuxGSM's monitor backs off while an
# update or a backup is running by looking for that command's process, and up to v26.3.0 it asked
# `pgrep -fcx "/bin/bash ./<s> update"` — which matches ONLY a script started as `./<s>`
# (lgsm/modules/command_monitor.sh). The panel's `15 5 * * * /home/<u>/<s> update` ran as
# `/bin/bash /home/<u>/<s> update`, so the panel's own */5 monitor did not see it: an update that
# had stopped the server for SteamCMD was "restarted" by monitor in the middle of the download.
# v26.4.0 (#5015) matches both forms; an account stays on its release until update-lgsm runs, and
# `./<s>` is the form every release recognises.
LGC_CRON_CMDS = ("monitor", "mods-update", "update", "update-lgsm")


def lgc_cron_core(user, selfname, cmd):
    """The command a panel cron line runs for LinuxGSM's `cmd` (see LGC_CRON_CMDS)."""
    return f"cd /home/{user} && ./{selfname} {cmd}"


def _lgc_legacy_core(user, selfname, cmd):
    """The full-path form panel cron lines used before lgc_cron_core; still recognised."""
    return f"/home/{user}/{selfname} {cmd}"


def lgc_cron_cmd_ere(user, selfname, cmds):
    """The `grep -E` text for `<any form> (<cmds>)` ending a word in a crontab line.

    The forms: the old full path, lgc_cron_core's `cd /home/<u> && ./<s>`, and the ways an operator
    writes that by hand — `cd /home/<u>/ && ./<s>`, `cd /home/<u>; ./<s>` — each with the command
    followed by a blank or ending the line (`... ./<s> monitor` with nothing after it). Every
    Autostart check and cron writer reads lines through this (or _lgc_cmd_re, its Python twin), so
    a line one of them counts is one the others remove.

    The names are game_idents_ok'd by every caller; "." is the one ERE metacharacter they can
    carry, and it is made literal so it cannot match a neighbouring name.
    """
    u, s = user.replace(".", "[.]"), selfname.replace(".", "[.]")
    return f"(/home/{u}/{s}|cd /home/{u}/? *(&&|;) *[.]/{s}) ({cmds})( |$)"


def _lgc_cmd_re(user, selfname, cmds):
    """lgc_cron_cmd_ere as a Python pattern for a WHOLE command (`cmds`: names, e.g. ("monitor", "m"))."""
    u, s = re.escape(user), re.escape(selfname)
    return re.compile(r"(?:/home/%s/%s|cd /home/%s/? *(?:&&|;) *\./%s) (?:%s)\Z"
                      % (u, s, u, s, "|".join(map(re.escape, cmds))))


def _lgc_retired(selfname):
    """Whether `selfname` is the script of a game LinuxGSM retired (lgsm_data.RETIRED_GAMES)."""
    from panel.services import lgsm_data
    return lgsm_data.retired_game_by_script(selfname) is not None


def _cron_role(command, user, selfname):
    """A non-blocking LABEL for a panel-installed line so the admin knows what it is.

    They can still edit or delete it: 'autostart' for the LinuxGSM `monitor` cron, 'daily-restart'
    for the `.restart-pending` flag line, else ''. Unlike the old `managed`, this never locks the
    row.
    """
    selfname = selfname or user
    cmd = (command or "").strip()
    # Any form the Autostart switch removes (lgc_cron_cmd_ere), the `m` alias included.
    if _lgc_cmd_re(user, selfname, ("monitor", "m")).match(cmd):
        return "autostart"
    if ".restart-pending" in cmd:
        return "daily-restart"
    return ""


def _split_cron_line(line):
    """Split a crontab entry into (schedule, command).

    Returns (None, None) for a line that isn't a valid schedule+command entry.
    """
    line = line.strip()
    if line.startswith("@"):
        parts = line.split(None, 1)
        return parts[0], (parts[1] if len(parts) > 1 else "")
    parts = line.split(None, 5)
    if len(parts) < 6:
        return None, None
    return " ".join(parts[:5]), parts[5]


def _validate_cron(schedule, command):
    """Return (ok, message, line).

    Rejects anything that would break the crontab's one-entry-per-line structure. The command
    itself is free-form — it runs as the unprivileged game user via cron, exactly like the file
    editor writes arbitrary content — so only the schedule's charset and newlines are constrained.
    """
    schedule = (schedule or "").strip()
    command = (command or "").strip()
    if not schedule or not command:
        return False, "Schedule and command are both required.", None
    if any(c in (schedule + command) for c in ("\n", "\r", "\x00")):
        return False, "A cron entry can't contain line breaks.", None
    schedule = " ".join(schedule.split())   # normalise inner whitespace
    if not _CRON_SCHED_RE.match(schedule):
        return False, ("Invalid schedule — use 5 fields (min hour day month weekday) "
                       "or a @shortcut like @reboot / @daily / @hourly."), None
    return True, "", f"{schedule} {command}"


# ── Cron run-history: wrap user commands through a recorder so the panel can show each
# job's last-run time and success/error. The command runs via a tiny per-user script that
# writes "<rc> <start> <end>" to ~/.lgsm-cron/<id>.status and its output to <id>.log. The
# command is base64-encoded in the crontab line so nothing has to be escaped for cron
# (notably `%`, which cron treats specially) or the shell.
_CRON_RUNNER_SCRIPT = (
    "#!/bin/bash\n"
    "# LinuxGSM Panel cron wrapper — records a scheduled job's last-run time, exit code,\n"
    "# and (the tail of) its output so the panel can show success/error. Args: <id> <b64cmd>.\n"
    'D="$HOME/.lgsm-cron"; mkdir -p "$D"; chmod 700 "$D" 2>/dev/null\n'
    'ID="$1"; CMD="$(printf %s "$2" | base64 -d 2>/dev/null)"\n'
    'S=$(date +%s)\n'
    'bash -c "$CMD" > "$D/$ID.log" 2>&1\n'
    'R=$?\n'
    'printf "%s %s %s\\n" "$R" "$S" "$(date +%s)" > "$D/$ID.status"\n'
    "exit $R\n"
)
_CRON_WRAP_RE = re.compile(r"^/home/[^/\s]+/\.lgsm-cron/run\s+([0-9a-f]{6,})\s+([A-Za-z0-9+/=]+)\s*$")

# Said when the runner could not be written, so nothing was scheduled. Worded to state both halves
# — what failed AND that the crontab is untouched — because the old behaviour said "Added" and the
# operator's next move was to wait for a job that could never fire.
_RUNNER_FAILED = ("Couldn't install the job recorder on the host — nothing was scheduled. "
                  "Check that the host is reachable and that ~/.lgsm-cron isn't a file.")
_RUNNER_FAILED_NOW = ("Couldn't install the job recorder on the host — nothing was run. "
                      "Check that ~/.lgsm-cron isn't a file.")


def _cron_job_id(command):
    import hashlib
    return hashlib.sha256((command or "").encode("utf-8", "replace")).hexdigest()[:12]


def _install_cron_runner(server, user):
    """Install the per-user cron wrapper script (idempotent).

    Runs AS THE GAME USER (like the file manager) — never as root — so it can only ever touch that
    user's own home. Writing the runner as root could be redirected through a symlink a compromised
    game process planted in ~/.lgsm-cron; dropping to the user removes that escalation.

    Returns the rc. It used to be discarded, and that rc is the only thing that says whether the
    script the crontab line is about to point at actually exists: if ~/.lgsm-cron is already a
    regular file the `mkdir -p` fails and the `&&` chain writes nothing, and the tailscale/local
    transports answer a timeout with ("", "…", -1) rather than raising. Either way the crontab
    was then rewritten to call a script that is not there, the panel said "Added", and the job
    never ran — indistinguishable in the card from one that simply has not fired yet, because
    Last run reads the .status file the missing runner never writes.
    """
    import base64
    b64 = base64.b64encode(_CRON_RUNNER_SCRIPT.encode()).decode()
    # Absolute path (not ~) — `sudo -u` doesn't reliably set $HOME, and the game user's home
    # is /home/<user> by construction (useradd -m). Cron itself sets $HOME correctly when it
    # later runs the script, so the runner's own $HOME use resolves to the same dir.
    d = "/home/%s/.lgsm-cron" % user
    inner = ('mkdir -p {d} && chmod 700 {d} && '
             'printf %s {b} | base64 -d > {d}/run && chmod 700 {d}/run'
             ).format(d=_core._quote(d), b=_core._quote(b64))
    _out, _err, rc = _core.shell_as_game_user(server, user, inner, timeout=15)
    return rc


def _escape_cron_percent(cmd):
    r"""`\%` for every unescaped `%`. cron reads a bare `%` as "end of command, stdin follows"."""
    return re.sub(r"(?<!\\)%", r"\\%", cmd or "")


def _unescape_cron_percent(cmd):
    """The inverse, for DISPLAY: what cron will actually deliver to the shell."""
    return (cmd or "").replace("\\%", "%")


# A plain command — a path plus simple args, with no shell operators, quotes, or cron-special `%`. Such
# a command is safe to keep VISIBLE via the inline recorder, so the Autostart detection (which greps
# the raw crontab for `<base> monitor`) still finds it after the admin reschedules it here.
_SIMPLE_CMD_RE = re.compile(r"^[\w./ @:+=,-]+\Z")
# ...and the one compound form the panel writes itself (lgc_cron_core), which must stay visible for
# the same reason: set_autostart and install_game_cron find their lines by grepping the raw crontab.
_LGC_CD_CMD_RE = re.compile(r"^cd /home/[\w.-]+ && \./[\w.-]+ [\w-]+\Z")


def _wrap_cron_command(server, user, command):
    """Return the crontab command that records `command`'s runs.

    Toggle-backed and plain commands are kept VISIBLE (inline recorder) so the Autostart /
    daily-restart detection still works after a reschedule; anything with `%`, quotes, or shell
    operators uses the base64 runner (robust, no escaping needed).

    Returns None when the base64 runner could not be installed on the host — the caller must
    refuse rather than schedule a line pointing at a script that is not there. The two visible
    forms need nothing installed, so they can never fail here.
    """
    cmd = (command or "").strip()
    # ORDER MATTERS, and it was the other way round. The panel's OWN daily-restart line is
    # `touch /home/<u>/.restart-pending` — a plain command, which set_daily_restart writes WRAPPED
    # via the inline recorder. list_cron_jobs unwraps it for display, and rescheduling it in the
    # generic editor sent that display form back through here, where the .restart-pending branch
    # returned it bare: the panel's own line silently stopped reporting last-run and success after
    # any edit. Checked second, the branch now only catches a command the recorder cannot take.
    if _SIMPLE_CMD_RE.match(cmd) or _LGC_CD_CMD_RE.match(cmd):
        return _record_managed_cmd(user, cmd)   # plain command (incl. `<base> monitor`): visible + tracked
    if ".restart-pending" in cmd:
        # Kept VERBATIM because the daily-restart detection greps the raw crontab for this, and
        # wrapping a compound command in the inline recorder would move its redirect and its exit
        # status onto only the last statement. But verbatim is not the same as unescaped: this
        # branch ran BEFORE the base64 runner, which is the thing that makes `%` safe, and
        # _validate_cron permits `%`. cron truncates a line at the first unescaped `%` and feeds
        # the remainder in as stdin, so `… restart >> ~/log/r-%Y.log` quietly became
        # `… restart >> ~/log/r-` while the panel's editor showed the whole thing back.
        return _escape_cron_percent(cmd)
    import base64
    if _install_cron_runner(server, user) != 0:
        return None
    b64 = base64.b64encode(cmd.encode()).decode()
    return "/home/%s/.lgsm-cron/run %s %s" % (user, _cron_job_id(cmd), b64)


# Inline recorder for the panel's OWN managed jobs (autostart/monitor/update/restart-flag).
# Unlike the base64 form, it keeps the command VISIBLE so the managed-line detection (which
# greps for `<base> monitor` etc.) still matches — panel commands carry no `%` for cron to
# mangle, so it's safe to write the status suffix inline.
_CRON_REC_RE = re.compile(
    r"^mkdir -p /home/[^/\s]+/\.lgsm-cron && (.+?) > "
    r"/home/[^/\s]+/\.lgsm-cron/([0-9a-f]{6,})\.log 2>&1; R=\$\?;")


def _record_managed_cmd(user, core):
    """Wrap a FIXED panel command so cron records its exit code + time + output.

    Keeps the command itself readable in the crontab line. Pairs with _unwrap_cron_command /
    _read_cron_status. Panel-generated commands only (no user `%`).
    """
    d = "/home/%s/.lgsm-cron" % user
    jid = _cron_job_id(core)
    # \% because cron treats % specially; mkdir keeps the status dir self-healing.
    return (f"mkdir -p {d} && {core} > {d}/{jid}.log 2>&1; "
            f"R=$?; T=$(date +\\%s); echo \"$R $T $T\" > {d}/{jid}.status")


def _unwrap_cron_command(command):
    """(original_command, job_id) if `command` is a panel-wrapped cron command, else (command, None).

    Wrapped means either the base64 recorder for user jobs or the inline recorder for managed jobs;
    (command, None) so plain/legacy entries display and behave unchanged.
    """
    import base64
    c = (command or "").strip()
    m = _CRON_WRAP_RE.match(c)
    if m:
        try:
            return base64.b64decode(m.group(2)).decode("utf-8", "replace"), m.group(1)
        except Exception:
            return command, None
    m2 = _CRON_REC_RE.match(c)
    if m2:
        return _unescape_cron_percent(m2.group(1).strip()), m2.group(2)
    # Unwrapped: a legacy line, or one this module wrote verbatim. `\%` in a crontab IS an escaped
    # percent, so showing it as `%` is showing what cron will hand the shell — and it is what has
    # to come back from the editor for a round-trip through _escape_cron_percent to be a no-op.
    return _unescape_cron_percent(command), None


# Rendering a failed job's captured output into ONE readable line. LinuxGSM paints its console
# with ANSI colour and appends its verdict as a separate " ... FAIL" line, so a blind last-N-lines
# tail shows escape soup whose informative line ("curl: (22) ... 404") may not even be in it.
# A line that is ONLY a verdict token: no information once the panel already knows the job failed.
_CRON_VERDICT_RE = re.compile(r"^[.\s]*(OK|FAIL|ERROR|SKIP|UPDATE|WARNING|INFO|CANCELED)[.\s]*$", re.I)
_CRON_WHY_RE = re.compile(r"fail|error|cannot|can't|denied|refus|timed? ?out|no such|not found|"
                          r"missing|unable|invalid|permission|traceback|curl: \(|wget:", re.I)


def _cron_log_text(b64):
    r"""Decode the base64 log tail the reader ships.

    Base64 is what keeps the tab-delimited wire format intact: a game log is arbitrary bytes, and
    LinuxGSM's `\r` repaints alone would end a record early — the text=True transports fold `\r`
    into `\n`, and str.splitlines() splits on it — taking the failure reason with them. Lenient at
    both steps: whatever the game server printed is not necessarily valid UTF-8, and a log we
    cannot decode must not cost us the other jobs.
    """
    import base64 as _b64
    import binascii
    try:
        return _b64.b64decode(b64 or "", validate=False).decode("utf-8", "replace")
    except (binascii.Error, ValueError):
        return ""


def _cron_log_lines(raw):
    r"""The log tail's rendered lines: ANSI stripped, `\r` redraws honoured, bare verdicts dropped."""
    lines = []
    for chunk in (raw or "").split("\n"):
        seg = " ".join(terminal.render_line(chunk).split())
        if seg and not _CRON_VERDICT_RE.match(seg):
            lines.append(seg)
    return lines


def _last_distinct(lines, n=3):
    """The last `n` DISTINCT lines, in chronological order."""
    keep = []
    for ln in reversed(lines):
        if ln not in keep:
            keep.insert(0, ln)
        if len(keep) == n:
            break
    return keep


def _join_newest_first(keep, limit):
    """Join whole lines from the newest back while they fit in `limit`, never mid-word."""
    out = ""
    for ln in reversed(keep):                    # newest first, so it always makes the cut
        nxt = ln if not out else ln + " " + out
        if len(nxt) > limit:
            break
        out = nxt
    return out


def _clean_cron_error(raw, limit=240):
    r"""One-line summary of WHY a job failed, from its decoded log tail.

    Strips ANSI, honours `\r` redraws (only a line's final repaint is what a terminal shows), drops
    bare " ... FAIL" verdict lines, then keeps the last few DISTINCT lines that say something — the
    fatal one comes last, and LinuxGSM's fetch retry prints the SAME reason once per mirror, which
    would otherwise spend the whole budget on one sentence. Fills from the newest line back in
    whole lines, never mid-word.
    """
    lines = _cron_log_lines(raw)
    why = [ln for ln in lines if _CRON_WHY_RE.search(ln)] or lines
    keep = _last_distinct(why, 3)                # last 3 DISTINCT lines, chronological
    out = _join_newest_first(keep, limit)
    return out or (keep[-1][:limit] if keep else "")


# The lines LinuxGSM v26.4.0 prints when players online kept it from the job (command_stop.sh,
# command_restart.sh): fixed English in its scripts. A POSIX ERE for grep -E over the raw log, where
# colour codes sit inside LinuxGSM's "[ INFO ]" tag, so only the word is required before the text.
_LG264_CRON_POSTPONED_ERE = ("INFO.*([0-9]+ players are on the server: (stop prevented|restart "
                             "postponed)|(Update|Backup) postponed until the server is empty)")
# LinuxGSM v26.5.0's second update while one runs (lgsm_players._LG265_BUSY_RE): exit 0, nothing
# done. A cron job is not a terminal, so v26.5.0 writes the line plain (#5117).
_LG265_CRON_BUSY_ERE = "INFO.*Checking update: Update is already running"


def _lg265_runs_update(cmd):
    """Whether a cron command line runs an update-family command (lgsm_players.LG265_BUSY_ACTIONS).

    Only those can have been skipped as "Update is already running": a scheduled start or restart
    with updateonstart="on" prints the same line and still runs.
    """
    from panel.services.lgsm_players import LG265_BUSY_ACTIONS
    words = (cmd or "").split()
    return any(w in LG265_BUSY_ACTIONS and i and "/" in words[i - 1] for i, w in enumerate(words))


def _lg264_runs_monitor(cmd):
    """Whether a cron command line runs LinuxGSM's `monitor` (`<path>/<script> monitor ...`, or `m`)."""
    words = (cmd or "").split()
    return any(w in ("monitor", "m") and i and "/" in words[i - 1] for i, w in enumerate(words))


def _read_cron_status(server, user):
    """{job_id: {last_run(epoch), ok(bool), error(str), rc(int)}} from the recorder's status files.

    Read for `user`. Runs AS THE GAME USER so reading a job's log can't be redirected through
    a symlink to a root-only file (info leak) — it only ever reads that user's own files. One
    shell round-trip; best-effort (empty on any error).
    """
    d = "/home/%s/.lgsm-cron" % user
    # The log tail is base64'd so NOTHING in it can break the tab-delimited protocol — a game log
    # carries \r repaints, stray control bytes and invalid UTF-8, any of which would otherwise end
    # the record early (or fail the transport's strict decode) and cost us the failure reason. Cap
    # the bytes BEFORE encoding so the reply stays bounded; single line per job, so split on \n.
    inner = (f'cd {_core._quote(d)} 2>/dev/null || exit 0; '
             'for s in *.status; do [ -e "$s" ] || continue; id="${s%.status}"; '
             'read rc st en < "$s" 2>/dev/null; err=""; '
             '[ "$rc" != "0" ] && err="$(tail -n 40 "$id.log" 2>/dev/null | tail -c 3000 '
             '| base64 | tr -d "\\n")"; '
             # LinuxGSM v26.4.0 exits 0 when it postpones or refuses for players online
             # (lgsm_players.outcome): that run did nothing, so it is not shown as "OK". Nor is
             # v26.5.0's update skipped because another one held its lock (pp=2).
             'pp=0; [ "$rc" = "0" ] && grep -qE ' + _core._quote(_LG264_CRON_POSTPONED_ERE)
             + ' "$id.log" 2>/dev/null && pp=1; '
             '[ "$pp$rc" = "00" ] && grep -qE ' + _core._quote(_LG265_CRON_BUSY_ERE)
             + ' "$id.log" 2>/dev/null && pp=2; '
             'printf "%s\\t%s\\t%s\\t%s\\t%s\\t%s\\n" "$id" "$rc" "$st" "$en" "$err" "$pp"; done')
    out, _, _ = _core.shell_as_game_user(server, user, inner, timeout=12)
    status = {}
    for line in (out or "").split("\n"):
        parts = line.split("\t")
        if len(parts) < 4:
            continue
        jid, rc, en = parts[0], parts[1], parts[3]
        err = parts[4] if len(parts) > 4 else ""
        try:
            status[jid] = {"last_run": int(en), "ok": rc == "0", "rc": int(rc),
                           "error": _clean_cron_error(_cron_log_text(err)),
                           "postponed": len(parts) > 5 and parts[5].strip() == "1",
                           "busy": len(parts) > 5 and parts[5].strip() == "2"}
        except ValueError:
            continue
    return status


# Scheduled Tasks reads cron's journal one span at a time, newest first (tools/panel-helper's
# CRON_JOURNAL_SPANS), and stops after the first span that leaves every job it needs a time for with
# one. Most jobs ran within the hour, so most reads are one short call.
_CRON_SPANS = ("hour", "day", "fortnight")
# How long list_cron_jobs reuses a read for the same account and the same jobs. Every crontab write
# the panel makes drops the account's entry (_core._rewrite_crontab).
_RUN_TIMES_TTL = 60
_RUN_TIMES_MAX = 256


def _read_cron_run_times(server, user, wants=None):
    """{command_string: last_run_epoch} from cron's OWN execution log (journald).

    So that panel-managed and legacy entries — which the recorder doesn't wrap — still show WHEN
    they last ran. Cron logs the command it ran but not its exit status, so this is time-only.
    Best-effort (empty if cron logging is off/unavailable). `wants`: the commands a time is
    wanted for; the read stops once each has one. None reads every span.
    """
    # journal-cron-account answers with the newest line of each command THIS account ran in a span:
    # a few lines. journal-cron, which printed every account's 14 days oldest first, passed the
    # transport's output cap on a host with a few */5 jobs (the read then reported nothing), and it
    # is only asked now of a panel-host helper too old for the new verb.
    times = {}
    for span in _CRON_SPANS:
        got, more = _cron_span_times(server, user, span)
        if got is None:
            return {}
        for cmd, epoch in got.items():
            times[cmd] = max(times.get(cmd, 0), epoch)
        if not more or (wants is not None and all(_match_run_time(times, w) is not None for w in wants)):
            break
    return times


def _cron_span_times(server, user, span):
    """({command: epoch} from one span's read, whether a wider span may be read); None: report none."""
    try:
        out, err, rc = _core.run_privileged(server, "journal-cron-account", [user, span], timeout=12,
                                            merge_stderr=False)
    except _priv.VerbError:
        return None, False      # not a name the panel acts on (crontab-list refuses it too)
    if rc == 2 and "unknown verb" in (err or ""):
        # The panel host's helper predates the verb: install.sh refreshes it, a plain git pull
        # does not. The window read, as before; filtered here.
        out, _, _ = _core.run_privileged(server, "journal-cron", [], timeout=12, merge_stderr=False)
        whole = True            # that read is the whole window: nothing wider to ask for
    elif rc != 0:
        return {}, False        # a host that did not answer is not asked for a wider span
    else:
        whole = False
    if _cron_read_capped(out, user):
        return None, False
    return _cron_run_times_from(out, "(%s) CMD " % user), not whole


def _cron_read_capped(out, user):
    """Whether a journal read reached the transport's output cap (and so says nothing)."""
    # Every transport keeps the first _MAX_OUTPUT_BYTES and discards the rest. journal-cron prints
    # its window OLDEST first, so a read at the cap holds only the oldest days, and "last run"
    # would be the last run BEFORE the cut — days stale, shown as current. Such a read says
    # nothing about when a job last ran.
    if len((out or "").encode("utf-8", "replace")) < _core._MAX_OUTPUT_BYTES - _JOURNAL_CAP_MARGIN:
        return False
    _core._log.warning("cron journal read for %s reached the output cap; last-run times from "
                       "it would be stale, so none are reported", user)
    return True


def _cron_run_times_for(server, user, wants):
    """_read_cron_run_times for list_cron_jobs, reused for _RUN_TIMES_TTL s per (host, account, jobs)."""
    key = cron_times_key(server, user)
    wanted = tuple(sorted(set(wants)))
    hit = _core.CRON_TIMES.get(key) if key else None
    if hit and hit[1] == wanted and 0 <= time.monotonic() - hit[0] < _RUN_TIMES_TTL:
        return hit[2]
    times = _read_cron_run_times(server, user, wanted)
    if key:
        if len(_core.CRON_TIMES) >= _RUN_TIMES_MAX:
            _core.CRON_TIMES.clear()
        _core.CRON_TIMES[key] = (time.monotonic(), wanted, times)
    return times


def cron_times_key(server, user):
    """_core.CRON_TIMES's key for `user` on `server`, or None for a record with no id (nothing is kept).

    _core._rewrite_crontab drops the same (id, account) key.
    """
    sid = getattr(server, "id", None)
    return (sid, user) if isinstance(sid, int) else None


def _cron_journal_wants(lines, status):
    """The commands of the crontab `lines` whose last run only cron's journal can tell.

    A job the recorder has a status for shows that (_cron_job_history), so it needs no journal read.
    """
    wants = []
    for raw in lines:
        cmd = _split_cron_line(raw.strip())[1]
        display_cmd, jid = _unwrap_cron_command(cmd)
        if not status.get(jid or _cron_job_id(display_cmd)):
            wants.append(display_cmd or cmd)
    return wants


def _cron_run_times_from(out, marker):
    """{command: last_run_epoch} from the journal text `out`, for the lines carrying `marker`.

    In either order: journal-cron-account prints newest first, journal-cron oldest first, so the
    newest time seen for a command is the one kept.
    """
    # Over-long lines are skipped before anything else looks at them. The journal is the remote's
    # to write, and this runs on the request greenlet: the regex that used to pull the command out
    # (`\)\s+CMD\s+\((.*)\)\s*$`) is quadratic on a line of repeated ") CMD (" fragments with
    # no closing parenthesis, so one hostile line froze the whole panel — every user and host —
    # until it finished. A crontab command is a few hundred bytes; nothing real is lost.
    out = "\n".join([ln for ln in (out or "").splitlines()
                     if marker in ln and len(ln) <= _MAX_CRON_LOG_LINE][-800:])
    times = {}
    for line in (out or "").splitlines():
        cmd = _cron_log_command(line, marker)
        if cmd is None:
            continue
        # Only an entry's FIRST line counts, and only a plain epoch: `-o short-unix` starts that
        # line with `<seconds>.<micro>` in column 0 and indents a message's continuation lines,
        # which any local account can fill (it sets its own comm to "cron"). `int(float(tok))`
        # took one such line's `inf` and raised OverflowError, and the Scheduled Tasks card 500'd.
        m = _R39C_CRON_EPOCH.match(line)
        if not m:
            continue
        times[cmd] = max(times.get(cmd, 0), int(m.group(1)))
    return times


# The journal's own timestamp at the start of an entry's first line: whole seconds (12 digits is
# far past any real date) and an optional fraction, then a blank.
_R39C_CRON_EPOCH = re.compile(r"([0-9]{1,12})(?:\.[0-9]{1,9})?[ \t]")
# A cron command line is a few hundred bytes; a journal line longer than this is not one.
_MAX_CRON_LOG_LINE = 4096
# How close to the transport's output cap a journal read may come before it counts as truncated:
# the cut lands mid-line, and decoding and stripping move the length by a few bytes either way.
_JOURNAL_CAP_MARGIN = 4096


def _cron_log_command(line, marker):
    """The command in a cron journal line `<epoch> ... (<user>) CMD (<command>)`, or None.

    Plain string search, not a regex: find the marker, expect "(", and take everything up to the
    line's final ")". Linear in the line's length whatever the line contains.
    """
    i = line.find(marker)
    if i < 0:
        return None
    rest = line[i + len(marker):].strip()
    if len(rest) < 2 or rest[0] != "(" or rest[-1] != ")":
        return None
    return rest[1:-1].strip()


# Every hourly restart-when-empty check set_daily_restart has ever written, so the in-place upgrade
# below can recognise one by its EXACT shape — and only by that. An operator's own job that merely
# mentions the flag, and a panel line an operator has since edited by hand, match none of these and
# are left as they are. Read out of the function's history (`git log -S` / `git show` over
# ssh_manager.py, then panel/ops/ssh_manager/_core.py), oldest first:
#
#   16cff95 until #331   the query went to 127.0.0.1 (4557e9a moved it to the host's own IP), jq
#                        counted `.players|length`, and the condition restarted on an empty, 0 or
#                        null P. gamedig prints {"error":...} when a query fails and jq counts that
#                        as 0, so every failed query restarts the server; and a Source server does
#                        not answer on 127.0.0.1 at all, so a line still on 127.0.0.1 restarts it
#                        every day whoever is playing on it. A game with no gamedig type or port
#                        got `P=; ` and the same condition.
#   ... after #362       #362's in-place heal gave the lines above `PATH=...; ` and changed nothing
#                        else, so the old query, filter and condition are still there.
#   2a3e69b (#331)       the guarded filter (`... else empty end`) and a counted `[ "$P" = 0 ]`;
#                        no query became `if true`.
#   0816ced (#362)       the same with PATH=/usr/local/bin:/usr/bin:/bin. It still counted the
#                        player LIST, which a Minecraft Bedrock reply always leaves empty and a
#                        Java server hiding its players does too (numplayers alone carries the
#                        count), so such a server read as a counted 0 with people on it.
#   ws6-security         the same, counting _core.GAMEDIG_HUMANS_JQ: today's line.
#
# The PATH is the literal #362 wrote, not _core.CRON_TOOL_PATH: this table is history. A unit gate
# requires that what set_daily_restart writes today is in it, so changing that line without adding
# its shape here fails the suite instead of leaving the new line unrecognised.
_RC_JQ_OLD = "'.players|length'"
_RC_JQ_GUARD = "'if (.players|type==\"array\") then (.players|length) else empty end'"
_RC_JQ_HUMANS = ("'if (.players|type==\"array\") then ([(.players|length), "
                 "((.numplayers|numbers) - ([(.bots|arrays|length), (.raw.numbots?|numbers)] "
                 "| max // 0))] | max) else empty end'")
_RC_COND_OLD = 'if [ -z "$P" ] || [ "$P" = 0 ] || [ "$P" = null ]; then '
_RC_COND_COUNTED = 'if [ "$P" = 0 ]; then '
_RC_PATH_362 = "PATH=/usr/local/bin:/usr/bin:/bin; "


def _restart_check_res(user, selfname):
    """The compiled shapes above for this account's own flag and this server's own script.

    The query's type, address and port are captured; everything else must match byte for byte.
    """
    flag = re.escape(f"/home/{user}/.restart-pending")

    def query(path, jq):
        return (re.escape("P=$(" + path + "gamedig --type ")
                + r"(?P<type>[A-Za-z0-9_.-]{1,64}) (?P<host>\d{1,3}(?:\.\d{1,3}){3}):(?P<port>\d{1,5})"
                + re.escape(" 2>/dev/null | jq -r " + jq + " 2>/dev/null); "))
    shapes = (
        query("", _RC_JQ_OLD) + re.escape(_RC_COND_OLD),             # 16cff95 until #331
        re.escape("P=; " + _RC_COND_OLD),                             # ... with no query
        query(_RC_PATH_362, _RC_JQ_OLD) + re.escape(_RC_COND_OLD),    # ... after #362's PATH heal
        query("", _RC_JQ_GUARD) + re.escape(_RC_COND_COUNTED),        # 2a3e69b (#331)
        query(_RC_PATH_362, _RC_JQ_GUARD) + re.escape(_RC_COND_COUNTED),   # 0816ced (#362)
        query(_RC_PATH_362, _RC_JQ_HUMANS) + re.escape(_RC_COND_COUNTED),  # ws6-security, today
        re.escape("if true; then "),                                  # #331 onward, no query
        # Minecraft Bedrock's console-log tally (bedrock.bedrock_count_sh), today.
        re.escape("P=$(%s); " % bedrock.bedrock_count_sh(selfname))
        + "(?P<mcb>" + re.escape('if [ "$P" = "OK 0" ]; then ') + ")",
    )
    head = re.escape("[ -f ") + flag + re.escape(" ] && { ")
    tail = (re.escape(f"/home/{user}/{selfname} restart >/dev/null 2>&1; rm -f ") + flag
            + re.escape("; fi; }"))
    return [re.compile(head + "(?:" + s + ")" + tail + r"\Z") for s in shapes]


def _restart_check_now(server, user, selfname, found, target, host_of):
    """What set_daily_restart would write today in place of the recognised line `found`.

    `found` is a match from _restart_check_res; this is its command, not its schedule.

    The gamedig type and port are the SERVER's (`target` is (game_type, port, query_type)), exactly
    what set_daily_restart is given; a caller that does not know the server passes neither game
    type nor port and the line's own are kept. The
    address is the host's, via _gamedig_host (`host_of` memoises it across the loop) — except that
    _gamedig_host answers 127.0.0.1 when it could not look, and a line that already names the
    host's real address keeps it rather than being moved to one a Source server never answers on
    by a lookup that failed.
    """
    got = found.groupdict()
    gdtype, qport = _restart_check_target(got, *target)
    mcb = _restart_check_bedrock(got, target[0], target[1])
    host = _restart_check_host(got, host_of) if (gdtype and qport) else None
    return _core.daily_restart_check_cmd(user, selfname, gdtype, host, qport, bedrock.BEDROCK_GAME if mcb else None)


def _restart_check_bedrock(got, game_type, port):
    """Whether the rewritten check counts Minecraft Bedrock's console log (bedrock.py).

    The server's game decides, as in set_daily_restart; a caller that knows neither its game type
    nor its port keeps what the line already does. A Bedrock line written with gamedig's `mbe`
    query, which a NetherNet server never answers, becomes the log tally on the next upgrade pass.
    """
    if game_type is None and port is None:
        return got.get("mcb") is not None
    return bedrock.is_bedrock(game_type)


def _restart_check_target(got, game_type, port, query_type=None):
    """(gamedig type, port) for the rewritten check: the server's, or the line's own when unknown.

    The server's type is _gamedig_type's, the per-server override first, as every player read in
    this module resolves it. The map alone wrote `if true` for a game queryable only through the
    override, and the hourly check restarted it daily whoever was playing.
    """
    if game_type is None and port is None:
        return got.get("type") or "", got.get("port") or ""
    return _gamedig_type(game_type, query_type), port


def _restart_check_host(got, host_of):
    """The host's address — unless the lookup failed (127.0.0.1) and the line names a real one."""
    host = host_of()
    if host == "127.0.0.1" and got.get("host") and got["host"] != "127.0.0.1":
        host = got["host"]
    return host


def upgrade_managed_cron_tracking(server, user, selfname=None, game_type=None, port=None,
                                  query_type=None):
    """IN-PLACE upgrade of the panel's own cron lines, without changing schedules or on/off state.

    Each existing line is transformed where it stands, so nothing is added and no setting can
    flip; the one line ever removed is a weekly `update-lgsm` for a game LinuxGSM retired, which can
    only fail (_CronUpgrade.drop). The upgrades:

      * the simple managed commands are re-wrapped through the inline recorder, so their runs
        start reporting success/error;
      * a restart-when-empty check in any shape set_daily_restart has ever written (the table
        above _restart_check_res) is rewritten to exactly what set_daily_restart writes
        for this server today (_core.daily_restart_check_cmd): the host's own address, the server's
        port and gamedig type (`game_type`/`port`, and the per-server `query_type` override; the
        line's own when the caller passes neither game type nor port),
        the guarded jq filter, the counted-zero condition and gamedig's PATH. Lines written before
        #331 restart whenever the player query fails, and the oldest of them send it to 127.0.0.1,
        which a Source server does not answer — so those restarted the server every day with
        players on it. The line keeps its own schedule; the daily time lives on the flag line,
        which this does not move;
      * a panel line in the old full-path form (`/home/<u>/<s> update`) is rewritten to
        lgc_cron_core's `cd /home/<u> && ./<s> update`, which every LinuxGSM monitor recognises,
        and its last run (~/.lgsm-cron/<id>.log and .status) is moved to the new line's job id,
        so its last run, success and LinuxGSM's "postponed" do not read as never-run
        (_lgc_carry_cron_state);
      * a restart check this does NOT recognise (an operator has edited it) that still calls a
        bare `gamedig` only has that one call given the PATH (_core.CRON_TOOL_PATH): cron's own
        PATH is /usr/bin:/bin, and a distro npm puts gamedig in /usr/local/bin. The rest of such a
        line is the operator's and is kept byte for byte.

    No-op once everything is upgraded. Runs on every Scheduled Tasks read, and daily from app.py
    for every game server, so a line written before any of these heals without the operator
    toggling anything. Returns True if it changed anything. Best-effort.
    """
    selfname = selfname or user
    # Unattended, daily, for every server: the lines it writes name the script, and cron runs them
    # through /bin/sh as the account. _rewrite_crontab checks the account; this checks the script.
    if not _core.game_idents_ok(user, selfname):
        return False
    # ...and the port the restart check is rewritten with: text stored in GameServer.port would be
    # text in the hourly line (see _core.set_daily_restart). Checked before the crontab is read, so
    # a refused pass costs nothing and changes nothing.
    try:
        _core.cron_port(port)       # validated, not converted: None vs "" still means what it did
    except ValueError:
        _core._log.warning("cron upgrade: refusing a port that is not a number for %s", user)
        return False
    # The read and the rewrite are ONE step under the account's crontab lock. The rewrite installs
    # new_lines as the WHOLE crontab — lines computed from the listing read here — and this runs on
    # every Scheduled Tasks page load. An add, edit or delete landing between the two was
    # overwritten by this pass's older view: an added job vanished and a deleted one came back,
    # each reported as success by the request that made it.
    with _core.crontab_lock(server, user):
        out, _, rc = _core.run_privileged(server, "crontab-list", [user], timeout=10,
                                          merge_stderr=False)
        # Only a crontab that was READ is rewritten. The rewrite below replaces the whole crontab
        # with what _upgrade_cron_lines kept, so a listing cut short by a dropped connection —
        # whatever lines arrived before it failed — would be installed as the entire crontab.
        # Nor one with a byte that is not UTF-8 text: the listing holds U+FFFD in its place, and
        # installing that would put it into the operator's own line for good.
        if rc != 0 or "\ufffd" in (out or ""):
            return False
        upgrade = _cron_upgrade_pass(server, user, selfname, (game_type, port, query_type))
        new_lines, changed = _upgrade_cron_lines(out, upgrade)
        if not changed:
            return False
        # Replace the whole crontab: drop everything (grep -vE '^' matches every line), re-add ours.
        ok, _ = _core._rewrite_crontab(server, user, "-vE '^'", new_lines)
        if ok:
            _lgc_carry_cron_state(server, user, _lgc_moved_job_ids(out, upgrade))
    return ok


def _lgc_moved_job_ids(out, upgrade):
    """{old job id: new job id or None} for the recorded lines an upgrade pass migrates (None: drops).

    A migrated line's command changes, so its job id (the command's hash) does; its run history
    under the old id would read as never-run — up to a week for update-lgsm — and stay as orphans.
    """
    moved = {}
    for raw in (out or "").splitlines():
        sched, cmd = _cron_entry(raw)
        if sched is None:
            continue
        disp, jid = _unwrap_cron_command(cmd)
        managed = _lgc_managed_core(cmd, disp, jid, _strip_devnull(cmd))
        if jid is None or managed is None:
            continue
        if managed in upgrade.drop:
            moved[jid] = None
        elif managed in upgrade.migrate:
            moved[jid] = _cron_job_id(upgrade.migrate[managed])
    return moved


def _lgc_carry_cron_state(server, user, moved):
    """Move each migrated job's ~/.lgsm-cron/<id>.log and .status to its new id; remove a dropped one's.

    As the game account, in its own ~/.lgsm-cron (like the recorder). A file the new id already has
    is kept: that run is newer. Best-effort: the crontab is already rewritten, and a move that did
    not happen costs one line of history, not a job.
    """
    if not moved:
        return
    d = _core._quote("/home/%s/.lgsm-cron" % user)
    steps = []
    for old, new in sorted(moved.items(), key=lambda kv: kv[0]):
        for ext in ("log", "status"):
            src = "%s/%s.%s" % (d, old, ext)
            if new is None:
                steps.append("rm -f -- %s" % src)
            else:
                dst = "%s/%s.%s" % (d, new, ext)
                steps.append("{ [ -f %s ] && [ ! -e %s ] && mv -- %s %s; }" % (src, dst, src, dst))
    try:
        _core.shell_as_game_user(server, user, "; ".join(steps) + "; true", timeout=15)
    except Exception:  # noqa: BLE001 - best-effort, see above
        _core._log.debug("cron upgrade: the run history could not be moved for %s", user, exc_info=True)


# One upgrade pass's fixed inputs: the account, its simple managed commands, its restart flag, the
# bare and PATH-carrying gamedig calls, the recognised restart-check shapes, `restart_now`
# (a recognised check's match -> what set_daily_restart would write for it today), `migrate`
# ({full-path managed command: its lgc_cron_core form}) and `drop` (managed commands of either form
# whose line is removed: update-lgsm for a game LinuxGSM retired, which can only fail).
_CronUpgrade = collections.namedtuple(
    "_CronUpgrade", "user simple_cores flag bare pathed checks restart_now migrate drop")


def _cron_upgrade_pass(server, user, selfname, target):
    """The _CronUpgrade for one pass over `user`'s crontab. `target`: (game_type, port, query_type)."""
    base = f"/home/{user}/{selfname}"
    flag = f"/home/{user}/.restart-pending"
    simple_cores = {f"{base} {c}" for c in ("start", "monitor", "mods-update", "update", "update-lgsm")}
    simple_cores.add(f"touch {flag}")
    migrate = {_lgc_legacy_core(user, selfname, c): lgc_cron_core(user, selfname, c) for c in LGC_CRON_CMDS}
    drop = set()
    if _lgc_retired(selfname):
        drop = {f(user, selfname, "update-lgsm") for f in (_lgc_legacy_core, lgc_cron_core)}
    _host = []

    def host_of():                 # one address lookup per pass, and only if a line needs one
        if not _host:
            _host.append(_core._gamedig_host(server))
        return _host[0]

    def restart_now(found):
        return _restart_check_now(server, user, selfname, found, target, host_of)
    return _CronUpgrade(user=user, simple_cores=simple_cores, flag=flag,
                        bare=_core.GAMEDIG_CRON_BARE, pathed=_core.gamedig_cron_call(),
                        checks=_restart_check_res(user, selfname), restart_now=restart_now,
                        migrate=migrate, drop=drop)


def _upgrade_cron_lines(out, upgrade):
    """(new_lines, changed): every line of the crontab listing `out`, upgraded where it stands."""
    new_lines, changed = [], False
    for raw in (out or "").splitlines():
        up = _upgraded_cron_line(raw, upgrade)
        if up != "":                    # "" is a line the pass drops (_CronUpgrade.drop)
            new_lines.append(raw if up is None else up)
        changed = changed or up is not None
    return new_lines, changed


def _cron_entry(raw):
    """(schedule, command) for a crontab line, or (None, None) for a blank line or a comment."""
    s = raw.strip()
    return (None, None) if (not s or s.startswith("#")) else _split_cron_line(s)


def _upgraded_cron_line(raw, upgrade):
    """The upgraded form of crontab line `raw`, None when it stays exactly as it is, "" to drop it."""
    sched, cmd = _cron_entry(raw)
    if sched is None:
        return None
    _disp, jid = _unwrap_cron_command(cmd)
    core = _strip_devnull(cmd)
    found = _first_match(upgrade.checks, cmd)
    managed = _lgc_managed_core(cmd, _disp, jid, core)
    if managed in upgrade.drop:
        return ""
    if managed in upgrade.migrate:      # the panel's full-path line → the form monitor recognises
        return f"{sched} {_record_managed_cmd(upgrade.user, upgrade.migrate[managed])}"
    if jid is None and core in upgrade.simple_cores:   # unwrapped simple managed line → wrap it
        return f"{sched} {_record_managed_cmd(upgrade.user, core)}"
    if found:                                   # the panel's own restart check, in any shape
        want = upgrade.restart_now(found)
        return f"{sched} {want}" if want != cmd else None
    if upgrade.flag in cmd and upgrade.bare in cmd:   # an edited restart check, calling a bare gamedig
        return raw.replace(upgrade.bare, upgrade.pathed, 1)
    return None


def _lgc_managed_core(cmd, disp, jid, core):
    """The managed command a line runs when it has the shape the PANEL writes, else None.

    Two shapes: the inline recorder whose job id is the hash of the very command it carries (a
    hand edit of the crontab that changes the command and not the id does not match), and the
    unwrapped `<command>` / `<command> > /dev/null 2>&1` written before the recorder existed.

    Shape is all there is to go on, and an operator's own line can have it: the Scheduled Tasks
    editor sends every SIMPLE command through this same recorder (_wrap_cron_command), so a
    `/home/<u>/<s> update` they added there is indistinguishable from the panel's and is migrated
    with it — to the same command run from the same directory, which changes nothing it does but
    the form LinuxGSM's monitor sees. For a game LinuxGSM retired, their `update-lgsm` line of
    either shape is dropped like the panel's: on such a game it can only fail (lgsm_data.RETIRED_GAMES),
    so nothing that ran is lost. A line in the base64 runner (a compound command) is never taken.
    """
    if jid is not None:
        return disp.strip() if (_CRON_REC_RE.match(cmd.strip()) and jid == _cron_job_id(disp.strip())) else None
    return core


def _strip_devnull(cmd):
    """`cmd` without the old `> /dev/null 2>&1` suffix, when it has one."""
    suffix = " > /dev/null 2>&1"
    return cmd[:-len(suffix)].strip() if cmd.endswith(suffix) else cmd


def _first_match(patterns, text):
    """The first of `patterns` that matches `text`, as its match object; None when none does."""
    return next((m for m in (r.match(text) for r in patterns) if m), None)


def _match_run_time(run_times, cmd):
    """Last-run epoch for `cmd` from the cron-log map.

    Exact match first; then substring, so a wrapped job's CORE command (e.g. `<base> monitor`)
    still matches its logged line whether it was the old `… > /dev/null 2>&1` form or the new
    recorder form. Newest match wins.
    """
    if not cmd:
        return None
    if cmd in run_times:
        return run_times[cmd]
    best = None
    for logged, epoch in run_times.items():
        if cmd in logged and (best is None or epoch > best):
            best = epoch
    return best


# What `crontab -u X -l` says, measured on a live host:
#
#   rc 0                                          the crontab was read (empty or not)
#   rc 1  stderr "no crontab for X"               the account genuinely has none
#   rc 1  stderr "crontab:  user `X\' unknown"     no such account
#   rc -1                                         the transport failed — an unreachable host
#                                                 answers ("", "...", -1), it does not raise
#
# Only the first two are ANSWERS. The message match is the one locale-dependent part, and it
# fails in the SAFE direction: a host whose cron speaks another language reports "couldn't read"
# for an account with no crontab, which is a worse page and not a wrong write.
_NO_CRONTAB_RE = re.compile(r"no crontab for", re.I)


def list_cron_jobs(server, user, selfname=None):
    """Read the game user's crontab as a list of jobs, or None if it could not be READ.

    Comment/blank lines are skipped. Each job: {raw, schedule, command, managed, last_run, ok,
    error}. `raw` is the exact line (identity for edit/delete); `command` is the un-wrapped,
    human-readable form. Run history comes from the recorder for user-added jobs (time + ok/error)
    and from cron's own log for managed/legacy jobs (time only — ok stays None, cron doesn't log
    exit status).

    None, NOT []. The rc was discarded here, so a host that did not answer produced "" and parsed
    to an empty list — indistinguishable from a user with no jobs. Two things acted on that:
    the page said "No scheduled tasks yet.", and _sync_toggles_from_cron treats the crontab as the
    source of truth for the Autostart and Daily-restart switches, so it saw both lines "gone" and
    turned both columns OFF. Merely OPENING Files & Config for a server whose host was briefly
    unreachable silently disabled its autostart — verified in a rendered panel: seeded with
    autostart=1, one page load, column 0, crontab on the host untouched. Nothing turns it back on,
    because the reconcile only ever mirrors what it read.
    """
    selfname = selfname or user
    out, err, rc = _core.run_privileged(server, "crontab-list", [user], timeout=10, merge_stderr=False)
    if rc != 0 and not _NO_CRONTAB_RE.search("%s\n%s" % (err or "", out or "")):
        return None
    lines = _cron_entries(out)
    status, run_times = _cron_history_inputs(server, user, lines)
    jobs = []
    for raw in lines:
        job = _cron_job_row(raw, user, selfname, status, run_times)
        if job is not None:
            jobs.append(job)
    return jobs


def _cron_history_inputs(server, user, lines):
    """(recorder status, journal run times) for the crontab job `lines`; the journal only if needed."""
    if not lines:
        return {}, {}       # no job: nothing to read a status or a run time for
    status = _read_cron_status(server, user)
    wants = _cron_journal_wants(lines, status)
    return status, (_cron_run_times_for(server, user, wants) if wants else {})


def _cron_entries(listing):
    """The lines of a crontab listing that are jobs: not blank, not a comment, a schedule and a command."""
    return [raw for raw in (listing or "").splitlines()
            if raw.strip() and not raw.strip().startswith("#") and _split_cron_line(raw.strip())[0] is not None]


def _cron_job_row(raw, user, selfname, status, run_times):
    """One crontab line as a list_cron_jobs row, or None for a blank line, a comment or a non-entry."""
    s = raw.strip()
    if not s or s.startswith("#"):
        return None
    sched, cmd = _split_cron_line(s)
    if sched is None:
        return None
    display_cmd, jid = _unwrap_cron_command(cmd)
    last_run, ok, error = _cron_job_history(status, run_times, jid, display_cmd, cmd)
    st = status.get(jid or _cron_job_id(display_cmd)) or {}
    return {
        "raw": raw, "schedule": sched, "command": display_cmd,
        "managed": _cron_line_managed(s, user, selfname),   # always False now — every line is editable
        "role": _cron_role(display_cmd, user, selfname),    # informational label only (autostart/daily-restart)
        "last_run": last_run, "ok": ok, "error": error,
        # The last run exited 0 having only postponed or refused (players online). Not the
        # `monitor` job: it prints "N players are on the server: restart postponed" when it
        # re-checks a request (command_monitor.sh), which is the monitor doing its job.
        "postponed": bool(st.get("postponed")) and not _lg264_runs_monitor(display_cmd),
        # ...or exited 0 having skipped an update because another one was running (v26.5.0).
        "busy": bool(st.get("busy")) and _lg265_runs_update(display_cmd),
    }


def _cron_job_history(status, run_times, jid, display_cmd, cmd):
    """(last_run, ok, error) for one job: the recorder's full status, else cron's own log time."""
    # Status is keyed by the wrapped id, or — so an on-demand "Run now" updates the row even
    # for an unwrapped job — the hash of the (display) command.
    st = status.get(jid or _cron_job_id(display_cmd))
    if st:                       # wrapped job that has RUN → full status from the recorder
        return st.get("last_run"), st.get("ok"), st.get("error", "")
    # No recorder status yet (unwrapped job, or a freshly-wrapped one that hasn't run in
    # the new form). Show the last-run TIME from cron's own log so it never regresses to
    # "—"; the core command matches both the old redirect form and the wrapped form.
    return _match_run_time(run_times, display_cmd or cmd), None, ""


def run_cron_job_now(server, user, raw, selfname=None):
    """Run a cron job's command NOW, DETACHED, as the game user.

    Records its exit code + output to the same status/log files a scheduled run uses, so the
    Last-run column updates (even for a slow job like `update`, which the detach keeps from hanging
    the request). The command is taken from the crontab line `raw` and un-wrapped to its core
    first. Best-effort; returns (ok, message).
    """
    _sched, cmd = _split_cron_line((raw or "").strip())
    core, jid = _unwrap_cron_command(cmd if cmd is not None else (raw or "").strip())
    core = (core or "").strip()
    if not core:
        return False, "Nothing to run."
    jid = jid or _cron_job_id(core)
    if _core.is_local_server(server) and _core.helper_present():
        return _run_now_in_scope(server, user, core, jid)
    return _run_now_detached(server, user, core, jid)


def _run_now_detached(server, user, core, jid):
    """run_cron_job_now's shell form: a remote, or the panel's host without the helper."""
    import base64
    d = "/home/%s/.lgsm-cron" % user
    # The command runs as `bash -c "<decoded>"`, as the scheduled runner (_CRON_RUNNER_SCRIPT) runs
    # it — never pasted into this line. Pasted, the operator's free text was part of the recorder's
    # own syntax: `backup.sh # nightly` commented out the redirect AND the status write, so "Run
    # now" said "Started" and Last run never changed; `a; b` logged only b; a trailing `&` was a
    # syntax error. Base64 has no character the shell reads.
    core_b64 = base64.b64encode(core.encode()).decode()
    rec = (f'bash -c "$(printf %s {core_b64} | base64 -d)" > {d}/{jid}.log 2>&1; R=$?; '
           f'T=$(date +%s); echo "$R $T $T" > {d}/{jid}.status')
    b64 = base64.b64encode(rec.encode()).decode()
    # setsid detaches the run so a long command records its result later instead of blocking;
    # `sudo -u` confines it to the game user's own privileges (same as a scheduled run). setsid
    # leaves the SESSION, not the cgroup: on the panel's own host, without the helper, `scope`
    # starts it in a user-manager scope where a per-user install has one (_core.user_scope_argv).
    inner = f"mkdir -p {d}; echo {b64} | base64 -d | setsid bash >/dev/null 2>&1 &"
    return _run_now_result(*_core.shell_as_game_user(server, user, inner, timeout=15, scope=True))


def _run_now_result(out, err, rc):
    """(ok, message) for a Run now launch.

    The job itself is DETACHED, so this rc says nothing about how the job ends — that lands in
    the .status file and shows up under Last run. What it DOES say is whether the launch happened
    at all. Discarding it meant an unreachable host, a refused sudo or a missing directory all
    answered "Started — the result will appear under Last run shortly", with an audit row
    recording success, for a job that was never started and whose Last run therefore never
    changes. run_command does not raise for those, so the route's except never saw it.
    """
    if rc != 0:
        return False, ((err or out or "Couldn't start the job on the host").replace("\n", " ")[:200])
    return True, "Started — the result will appear under Last run shortly."


def _run_now_in_scope(server, user, core, jid):
    """run_cron_job_now on the panel's own host with the helper: the `cron-run-now` verb.

    The `sudo -u … | setsid bash &` form left a task that starts the server — monitor, restart,
    update — in the panel's cgroup, where the next panel restart ended it. The helper runs the
    account's own recorder (~/.lgsm-cron/run, what a scheduled run of the same line runs) as that
    account, in a transient scope of its own. The recorder is (re)installed first, as the account,
    because an unwrapped legacy line never needed it.
    """
    import base64
    if _install_cron_runner(server, user) != 0:
        return False, _RUNNER_FAILED_NOW
    b64 = base64.b64encode(core.encode()).decode()
    try:
        out, err, rc = _core.run_privileged(server, "cron-run-now", [user, jid, b64], timeout=30,
                                            merge_stderr=False)
    except _priv.VerbError as exc:
        # The verb's own bounds refused an argument, and nothing was started: a command over 16 KB
        # of base64, or a job id longer than the verb's 64 hex characters (the crontab parser
        # accepts any length, so a hand-edited line can carry one). The reason is the validator's
        # own, which never echoes the value it refused.
        return False, i18n.Sentence("This task can't be run from here: {why}.", why=exc)
    return _run_now_result(out, err, rc)


# What the rewrite prints when the line to add is there already (a machine code), and what the viewer reads.
_CRON_TWICE = "cron_line_exists"
_ALREADY_SCHEDULED = "That task is already scheduled at the same time."


def add_cron_job(server, user, schedule, command, selfname=None):
    """Append a new cron entry to the game user's crontab (keeps all existing lines).

    The command is wrapped through the recorder so its runs are tracked.
    """
    ok, msg, _line = _validate_cron(schedule, command)
    if not ok:
        return False, msg
    schedule = " ".join(schedule.split())
    wrapped = _wrap_cron_command(server, user, command)
    # The runner write is what makes this line runnable; scheduling it anyway produced a crontab
    # entry that mails "No such file or directory" to a mailbox nobody reads, while the panel
    # reported "Added" with a success audit row. Refuse instead — nothing has been written yet.
    if wrapped is None:
        return False, _RUNNER_FAILED
    line = f"{schedule} {wrapped}"
    # Asked inside the rewrite, under the account's crontab lock: a request sent twice writes the task once.
    twice = (f"if crontab -l 2>/dev/null | LC_ALL=C grep -axF -e {_core._quote(line)} >/dev/null; "
             f"then echo {_CRON_TWICE} >&2; exit 4; fi; ")
    ok, msg = _core._rewrite_crontab(server, user, "", [line], extra_pre=twice)
    if not ok and (msg or "").strip() == _CRON_TWICE:
        return False, _ALREADY_SCHEDULED
    return ok, msg


# An update or delete names no line. The rewrite drops the line matching `raw`, and a blank one
# matches no task: delete answered "Deleted" having removed nothing, update added its line beside
# the old one — two schedules — and answered "Updated".
_R15B_NO_TASK = "No scheduled task selected."


def _r16b_dropped(res):
    """_rewrite_crontab's answer for an update or delete, with "no such line" said to the viewer.

    The line `raw` names had changed or gone since the page listed it, and nothing was installed.
    """
    ok, msg = res
    if not ok and msg == _core.CRON_DROP_GONE:
        return False, i18n.Sentence("That task has changed since the page loaded — reload "
                                    "Scheduled Tasks and try again.")
    return ok, msg


def update_cron_job(server, user, old_raw, schedule, command, selfname=None):
    """Replace an existing user cron entry (matched exactly by `old_raw`) with a new schedule+command.

    Refuses to touch a panel-managed line.
    """
    selfname = selfname or user
    old_raw = old_raw or ""
    if not old_raw.strip():
        return False, _R15B_NO_TASK
    if _cron_line_managed(old_raw, user, selfname):
        return False, "That entry is managed by the panel — use its own toggle to change it."
    ok, msg, _line = _validate_cron(schedule, command)
    if not ok:
        return False, msg
    schedule = " ".join(schedule.split())
    wrapped = _wrap_cron_command(server, user, command)
    # Same as add_cron_job: refuse BEFORE the rewrite, which here also protects the existing line
    # — the old entry would otherwise be dropped and replaced by one that cannot run.
    if wrapped is None:
        return False, _RUNNER_FAILED
    # -vxF: drop the line that exactly (whole-line, fixed-string) matches old_raw,
    # keep everything else, then append the rewritten (recorder-wrapped) entry.
    return _r16b_dropped(_core._rewrite_crontab(server, user, "", [f"{schedule} {wrapped}"],
                                                drop_line=old_raw))


def delete_cron_job(server, user, old_raw, selfname=None):
    """Remove a user cron entry (matched exactly by `old_raw`).

    Refuses to remove a panel-managed line.
    """
    selfname = selfname or user
    old_raw = old_raw or ""
    if not old_raw.strip():
        return False, _R15B_NO_TASK
    if _cron_line_managed(old_raw, user, selfname):
        return False, "That entry is managed by the panel — use its own toggle to change it."
    return _r16b_dropped(_core._rewrite_crontab(server, user, "", [], drop_line=old_raw))


# Printed LAST by the backup listing, so an answer that was cut short is not read as "none".
_BACKUP_LIST_DONE = "__LGSMP_BK_DONE__"


def list_game_backups(server, user, locks=None):
    """A game server's LinuxGSM backups (~/lgsm/backup/*.tar.*): [{name, size, created}], newest first.

    `locks`, a list, gets the backup.lock's start time (0 when unreadable) appended when a backup
    holds the lock now: also before its archive exists, which `in_progress` cannot say.

    Read as the game user; best-effort (empty on error). LinuxGSM compresses with zstd when
    available (.tar.zst), else gzip (.tar.gz) — match all archive types like LinuxGSM's own tooling
    does, not just .tar.gz.

    Returns None if the host could not be READ, which is not the same as a server with no backups.
    Both used to come back as [], and the Backups card said "No backups yet." about a directory it
    had never reached. Every caller has to choose: the two that size a new backup treat unknown as
    "no estimate" (they already did), and the one that DELETES to make room must not act on it.
    """
    bdir = "/home/%s/lgsm/backup" % user
    # Also report the backup.lock's start time (LinuxGSM holds it only while a backup runs, and
    # writes the archive under its final name while it's still growing). We report the lock's mtime
    # (= backup start) so we can flag ONLY an archive written AFTER the backup began as in-progress —
    # not a pre-existing backup that merely happens to be the newest. A lock is stale exactly when
    # LinuxGSM's own fn_backup_check_lockfile says so — `find backup.lock -mmin +60`, which it then
    # removes and runs anyway — so a crashed run's lock doesn't hide a real backup forever. (It was
    # `-mmin -60`, not quite that test's complement: a lock aged exactly 60 was in neither.)
    cmd = ('for f in %s/*.tar.*; do [ -e "$f" ] || continue; '
           'printf "F\\t%%s\\t%%s\\t%%s\\n" "$(basename "$f")" "$(stat -c%%s "$f")" "$(stat -c%%Y "$f")"; '
           'done; '
           'find /home/%s -maxdepth 4 -name "*backup.lock" ! -mmin +60 -printf "LOCK\\t%%T@\\n" '
           '2>/dev/null | head -1; printf "%%s\\n" ' + _BACKUP_LIST_DONE) % (bdir, user)
    out, _, rc = _core.shell_as_game_user(server, user, cmd, timeout=20)
    # A host that did not answer prints nothing, and so does a server with no backups yet.
    # rc is what tells them apart, and it was discarded. The SENTINEL is the other half, the
    # same shape _looks_installed uses: `cmd` ends in a pipeline through `head`, which exits 0
    # whatever happened before it, so rc alone cannot see a run that was cut short.
    if rc != 0 or _BACKUP_LIST_DONE not in (out or ""):
        return None
    res, lock_mtime = _parse_backup_listing(out)
    if lock_mtime is not None and locks is not None:
        locks.append(lock_mtime)
    res.sort(key=lambda b: b["created"], reverse=True)
    # Only the archive being written NOW is in-progress: a backup is running (lock present) AND the
    # newest file was created at/after the backup started (2s slack for clock granularity). A backup
    # that existed before the run keeps showing. lock_mtime==0 means "lock present, time unknown" —
    # fall back to flagging the newest so a partial can't masquerade as complete.
    if lock_mtime is not None and res:
        if lock_mtime == 0 or res[0]["created"] >= lock_mtime - 2:
            res[0]["in_progress"] = True
    return res


def _parse_backup_listing(out):
    """([{name, size, created}], lock_mtime) from the listing's F and LOCK lines, unsorted.

    lock_mtime is None with no running backup, 0 when the lock's time is unreadable.
    """
    res = []
    lock_mtime = None
    for line in (out or "").splitlines():
        parts = line.split("\t")
        if parts[0] == "LOCK":
            try:
                lock_mtime = int(float(parts[1]))
            except (ValueError, IndexError, OverflowError):
                lock_mtime = 0   # lock exists but its mtime is unreadable — see list_game_backups
            continue
        if len(parts) >= 4 and parts[0] == "F":
            try:
                res.append({"name": parts[1], "size": int(parts[2]), "created": int(parts[3])})
            except ValueError:
                continue
    return res, lock_mtime


def prune_game_backups(server, user, keep=3):
    """Keep only the newest `keep` LinuxGSM backups for a game server; delete the rest.

    Matches every archive type LinuxGSM produces (.tar.zst / .tar.gz / …), not just .tar.gz —
    otherwise large zstd backups would never be pruned and could fill the disk.

    NUL-delimited end to end. This was `ls -1t … | tail | xargs -r rm -f`, and xargs parses
    quotes and blanks: one file in the backup dir with a quote in its name ("unmatched single
    quote") stopped the prune for good, and a space split a name into two. The game user — or
    anything that writes as it — could leave such a file, after which old backups piled up until
    the disk was full and real backups failed. Returns True when the prune ran cleanly; a failure
    is logged rather than silently discarded.

    `-H` follows the backup dir itself when it is a symlink, the way the old glob (and
    list_game_backups) do. The path is fixed, so a symlink to a bigger disk is how an operator
    moves backups; plain find does not descend a symlinked starting point, printed nothing and
    exited 0, so every prune deleted nothing and reported success. Links INSIDE the dir are still
    not followed (-type f skips them).
    """
    if not _core.game_idents_ok(user):
        return False
    bdir = "/home/%s/lgsm/backup" % user
    keep = max(1, int(keep))
    cmd = ("find -H %s -maxdepth 1 -type f -name '*.tar.*' ! -name '.*' -printf '%%T@ %%p\\0' "
           "2>/dev/null | sort -z -rn | tail -z -n +%d | cut -z -d' ' -f2- | xargs -0 -r rm -f --"
           % (_core._quote(bdir), keep + 1))
    _o, err, rc = _core.shell_as_game_user(server, user, cmd, timeout=30)
    if rc != 0:
        _core._log.warning("backup prune for %s failed (rc=%s): %s", user, rc, (err or "")[:200])
    return rc == 0


def _fmt_size(nbytes):
    """Human-readable size (e.g. '1.2 GB', '640 MB') for backup/disk messages."""
    n = float(nbytes or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return ("%d %s" % (n, unit)) if unit in ("B", "KB") else ("%.1f %s" % (n, unit))
        n /= 1024
    return "%d B" % (nbytes or 0)


def backup_disk_info(server, user):
    """Free/total bytes of the filesystem that holds this game user's LinuxGSM backups.

    Measured on ~/lgsm/backup itself, not the home: an operator moves backups to a bigger disk by
    making that folder a symlink (prune_game_backups follows it with `find -H`), and df follows
    the link. Measuring the home then read the wrong disk, so the headroom prune deleted backups
    for space it never freed and the pre-flight check refused every backup. Falls back to the home
    while the folder does not exist yet (the first backup creates it there). Run as the game
    account, which can enter a 0700 home. Best-effort: returns zeros on error.
    """
    if not _core.game_idents_ok(user):
        return {"free": 0, "total": 0}
    home = "/home/%s" % user
    sh = 'd=%s; [ -d "$d" ] || d=%s; df -PB1 -- "$d"' % (_core._quote(home + "/lgsm/backup"), _core._quote(home))
    out, _, _ = _core.shell_as_game_user(server, user, sh, timeout=15)
    lines = [ln for ln in (out or "").splitlines() if ln.strip()]
    if len(lines) >= 2:
        parts = lines[-1].split()
        if len(parts) >= 4:
            try:
                return {"free": int(parts[3]), "total": int(parts[1])}
            except ValueError:
                pass
    return {"free": 0, "total": 0}


# Game-backup file names are "<selfname>-YYYY-MM-DD-HHMMSS.tar.<ext>" — a strict shape we
# require before ever touching a path (callers ALSO check the name is in the real backup list).
_GAME_BACKUP_CHARS = re.compile(r"[A-Za-z0-9._-]+\Z")
_GAME_BACKUP_EXT = re.compile(r"[A-Za-z0-9.]+\Z")


def _game_backup_name_ok(name):
    r"""Tell whether `name` has a game backup's shape: `<stem>.tar.<ext>`, from a fixed charset.

    It answers what `^[A-Za-z0-9._-]+\.tar\.[A-Za-z0-9.]+\Z` answered. That pattern retried its
    tail at every ".tar." in the name, so one made of ".tar." repeats took quadratic time. Only the
    LAST ".tar." with a character on each side needs trying: every earlier one leaves a longer
    extension that contains this one's, so if this extension is refused, all of theirs are too.
    """
    name = name or ""
    if not _GAME_BACKUP_CHARS.match(name):
        return False
    i = name.rfind(".tar.", 1, len(name) - 1)
    return i > 0 and bool(_GAME_BACKUP_EXT.match(name, i + 5))


def delete_game_backup(server, user, name):
    """Delete one game backup by file name from ~/lgsm/backup/, as the game user.

    Returns True on success. `name` is shape-validated here; the caller validates it against the
    actual listing.
    """
    if not _game_backup_name_ok(name) or not _core.game_idents_ok(user):
        return False
    path = "/home/%s/lgsm/backup/%s" % (user, name)
    _, _, rc = _core.run_command(server, _core.game_user_exec_cmd(user, ["rm", "-f", "--", path]),
                                 timeout=30, sudo=False)
    return rc == 0


def _as_user_argv(user, *args):
    """`sudo -u <user> <args…>` — the pre-helper fallback for reading a game user's own files.

    ONE call site on purpose. The unit suite counts direct ["sudo", …] argv sites as the measure of
    how far /etc/sudoers.d/linuxgsm-panel is from narrowing to the helper alone, and that count is a
    ratchet that may fall and never rise. The backup download and both download shapes of the file
    browser want the same escalation, so they share this rather than each growing another site.

    Only reached where `helper_present()` is False, which is also where the grant is still
    NOPASSWD:ALL — so this permits nothing the host does not already permit.

    An argv, so there is no shell to break out of — but sudo still RESOLVES the name, and "#0" is
    uid 0 to it. Held to game_user_cmd's check; raises UnsafeGameAccount, and every caller checks
    the account itself first.
    """
    _core._require_game_idents(user)
    return ["sudo", "-u", user] + list(args)


def stream_game_backup(server, user, name, chunk=262144):
    """Yield the bytes of ~/lgsm/backup/<name> as the game user, for a browser download.

    Works for local, paramiko and Tailscale-CLI remotes. `name` MUST already be validated by the
    caller (checked against the real backup list); we also re-check its shape here. Uses the
    (green, eventlet-patched) subprocess/paramiko IO so a multi-GB download doesn't block the
    event hub.
    """
    if not _game_backup_name_ok(name) or not _core.game_idents_ok(user):
        return
    path = "/home/%s/lgsm/backup/%s" % (user, name)

    if _core.is_local_server(server) or getattr(server, "auth_method", "") == "tailscale":
        argv = _backup_read_argv(server, user, name, path)
        if argv is not None:
            yield from _stream_backup_argv(argv, chunk)
        return

    # paramiko remote
    client = _core.get_connection(server)
    # exec_bounded: the wait for the exec reply has a bound too (see there).
    _in, out, _err = _core.exec_bounded(client, _core.game_user_exec_cmd(user, ["cat", path]),
                                        _core.STREAM_IDLE_TIMEOUT, _core.STREAM_IDLE_TIMEOUT)
    yield from _core.stream_channel(out, chunk, "backup download")


def _backup_read_argv(server, user, name, path):
    """The argv that reads a backup on the panel's host or a Tailscale-CLI remote, or None if refused."""
    if _core.is_local_server(server):
        # Was `sudo -u <user> cat <path>`. The verb keeps the property that mattered — the read
        # happens AS THE GAME USER, so a symlink planted at that path reaches only what that
        # user could already read. The helper drops supplementary groups, gid then uid before
        # opening; reading as root would have turned this into "hand me any file on the box".
        return (_priv.helper_argv("game-backup-read", [user, name])
                if _core.helper_present() else _as_user_argv(user, "cat", path))
    # The login and host are stored data handed to ssh as an argument — see
    # _core.ssh_destination. A refusal ends the download empty, like every other here.
    # -n: this ssh reads nothing, and without it ssh forwards whatever its stdin is — which was the
    # panel's own (see _stream_backup_argv). ConnectTimeout: a host that stops answering mid-dial
    # held the download request, and its green thread, for the kernel's TCP timeout.
    try:
        return ["ssh", "-T", "-n", "-o", "StrictHostKeyChecking=accept-new", "-o", "BatchMode=yes",
                "-o", "ConnectTimeout=%d" % _core._ssh_connect_timeout(), *_core.STREAM_ALIVE_OPTS,
                "-p", _core._ssh_port_arg(server), _core.SSH_DEST_SEP,
                _core.ssh_destination(server.username, _core._resolve_ts_host(server)),
                _core.game_user_exec_cmd(user, ["cat", path])]
    except (TypeError, ValueError):
        _core._log.warning("backup download: refusing the host's stored ssh login or address")
        return None


def _stream_backup_argv(argv, chunk):
    """Yield the stdout of `argv` in `chunk`-sized blocks, then reap the child.

    stdin is DEVNULL: it was inherited, so the helper verb or ssh got the panel's own stdin (a
    helper verb reads its stdin to EOF — _stream_argv in files.py says the same). And the child's
    exit status is READ: it was not, so a read that failed partway (the host dropped, the helper
    refused, the file vanished) ended the stream early and the browser saved a truncated archive
    under a 200. A non-zero exit at EOF now raises, which aborts the response mid-body — the
    download shows as failed instead of as a corrupt file.
    """
    p = subprocess.Popen(argv, stdout=subprocess.PIPE,  # nosec B603  # nosemgrep - argv list, no shell; the remote path is _quote()d above
                         stdin=subprocess.DEVNULL)
    try:
        while True:
            b = p.stdout.read(chunk)
            if not b:
                break
            yield b
    finally:
        rc = _core.reap_reader(p)
    # Reached only after the read loop hit EOF: a client abort (GeneratorExit at the yield) or a
    # failed read leaves through the finally above with its own exception, and is not judged here.
    if rc != 0:
        _core._log.warning("backup download: the reader exited %s — aborting the download",
                           rc)
        raise _core.StreamFailed("backup download failed (exit %s)" % rc)


def _ensure_backup_headroom(server, user, keep):
    """Make room for a new backup on a tight disk by deleting the OLDEST backups first.

    Keeps the newest keep-1, so a nearly-full host can still take a fresh backup instead of
    LinuxGSM aborting on "not enough disk space". Normally backups prune AFTER the run (peak =
    keep+1); this only kicks in when free disk is below ~1.15× the expected new-backup size.
    Returns a short note.
    """
    try:
        locks = []
        backups = list_game_backups(server, user, locks=locks)   # newest first, or None if unreadable
        if backups is None:
            # This function DELETES backups. A listing that could not be read tells us
            # nothing about what is on the host, and "nothing to prune" is the only safe
            # reading — the same stance the `total > 0` disk check below takes, for the
            # same reason, and that one was a bug here once already.
            return ""
        if not backups:
            return ""   # first backup — nothing to prune; let LinuxGSM/disk decide
        if locks or any(b.get("in_progress") for b in backups):
            # Another backup of this server is running right now (the control bar, a bot or a host
            # cron run LinuxGSM's backup outside the panel's lock). This run will meet that
            # backup's lock and fail, so pruning cannot make room for anything: it only deleted
            # finished backups, and on a tight disk all of them, behind an archive that may never
            # finish. The LOCK decides, not the archive: LinuxGSM takes it, then stops the server
            # (a graceful stop, tens of seconds) and only then starts writing, and for that whole
            # window there is no archive to flag (review 1016e, adversarial F3).
            return ""
        short = _backup_shortfall(server, user, backups)
        if short is None:
            return ""   # plenty of room, or we could not measure — keep full safety
        deleted = _prune_for_headroom(server, user, backups, keep, *short)
        if deleted:
            _core._log.info("freed disk before backing up %s: removed %d old backup(s)", user, deleted)
            return "freed space first (removed %d old backup%s)" % (deleted, "" if deleted == 1 else "s")
    except Exception:
        _core._log.debug("backup headroom check failed", exc_info=True)
    return ""


def _backup_shortfall(server, user, backups):
    """(free, need) when the disk is MEASURABLY too tight for another backup, else None."""
    # Estimate the next backup from the LARGEST existing one (worst case), ignoring 0-byte
    # failed archives — the newest can be tiny or empty and badly underestimate the need.
    est = max((b.get("size", 0) for b in backups), default=0)
    _disk = backup_disk_info(server, user)
    free, total = _disk.get("free", 0), _disk.get("total", 0)
    # `total` is the sentinel, exactly as run_game_backup's pre-flight check uses it: a failed
    # `df` reads as 0/0, and free=0 is always below any threshold — so a transport hiccup sent
    # this straight into the delete loop and removed backups to make room it never measured.
    # Measured on the test host: with df working, nothing was deleted; with the df read timed
    # out, two of four backups were deleted and the run reported "freed space first".
    #
    # The sibling 100 lines away already says the rule out loud — "Only enforce when we
    # actually read the disk (total > 0); a failed df reads as 0/0" — but it guards the path
    # that BLOCKS a backup. This is the path that DELETES them, which is the worse of the two
    # to get wrong, and it is the one that was missing the check.
    if not est or not total or free >= int(est * 1.15):
        return None
    return free, int(est * 1.15)


def _prune_for_headroom(server, user, backups, keep, free, need):
    """Delete junk, then the oldest valid backups beyond the newest keep-1, until `need` is free.

    Returns how many were deleted.
    """
    # 0-byte archives are failed backups (junk) — delete them first and never protect one.
    # Protect the newest keep-1 VALID backups; delete the oldest valid ones beyond that.
    # An archive still being written is neither: grown past 0 bytes it took a protected slot as
    # the newest VALID backup, and every finished one became a candidate.
    valid = [b for b in backups if b.get("size", 0) > 0 and not b.get("in_progress")]   # newest first
    # ...but not the archive a backup is writing right now (list_game_backups' in_progress): one
    # started outside the panel (the control bar, a bot, a host cron) is 0 bytes for its first
    # moments, and this runs before the panel's own run meets that backup's lock. Unlinked then,
    # the backup finished into a file nobody could reach.
    junk = [b for b in backups if b.get("size", 0) == 0 and not b.get("in_progress")]
    keep_newest = max(1, int(keep) - 1)
    candidates = junk + list(reversed(valid[keep_newest:]))     # junk first, then oldest valid
    deleted = 0
    for b in candidates:
        if delete_game_backup(server, user, b["name"]):
            free += b.get("size", 0)
            deleted += 1
        if free >= need:
            break
    return deleted


def _gamedig_type(game_type, query_type=None):
    """The gamedig `--type` to use for a server: an explicit per-server override, else the map.

    The override wins when set (the panel's GAMEDIG_TYPE map is only a default and can be
    wrong/missing, e.g. cod). The override is sanitised to a safe charset here too, so it can never
    break out of the query command regardless of upstream validation. Returns '' when the game
    isn't queryable.
    """
    # ...and never starting with `-` or `_`, as the route that sets it requires: a stored value
    # that begins with `-` (a restored or hand-edited row) reached gamedig as an option, not a type.
    qt = re.sub(r"[^a-z0-9_-]", "", (query_type or "").strip().lower()).lstrip("-_")[:40]
    return qt or _core.GAMEDIG_TYPE.get(game_type or "", "")


# gamedig's socketTimeout (milliseconds to wait for one packet; its default is 2000) for a type
# whose default wait is pure waste. gamedig's `minecraft` type runs three queries at once (the TCP
# Server List Ping, a GameSpy3 UDP query and a Bedrock RakNet ping) and answers only once all three
# have settled. A Java server answers the first, and the UDP two only with enable-query on, so every
# query waited out the full 2 s: measured on a host's own address, 2.35 s per query, 0.89 s with
# 500. The query is sent from the game's own host to its own address, so 500 ms per packet is long.
GAMEDIG_SOCKET_TIMEOUT_MS = {"minecraft": 500}


def gamedig_target(server, gdtype, port):
    """The `<address>:<port>` words of a `gamedig --type <gdtype>` command, plus any socketTimeout.

    The option follows the address: gamedig's option parser (minimist) reads it anywhere.
    """
    ms = GAMEDIG_SOCKET_TIMEOUT_MS.get(gdtype or "")
    return "%s:%d%s" % (_core._gamedig_host(server), int(port), " --socketTimeout %d" % ms if ms else "")


def _last_line(out):
    """The last line of `out`, stripped — or "" when there is no output at all."""
    return (out or "").strip().splitlines()[-1].strip() if (out or "").strip() else ""


def _json_int(v):
    """`v` when it is already an int (a decoded JSON number) a server could really have, else None.

    The number is the game server's to choose, so it is held to 0..COUNT_MAX (OWASP Input Validation Cheat
    Sheet, "Implementing Input Validation": a minimum and maximum for a number). One past 2**63 cannot be
    stored: it failed the usage history of every server and host saved in the same pass.

    Not named _int_or_none: game.py has one that PARSES, and the package resolves a name to the
    first submodule defining it — cron before game — so a second one here would silently replace
    it for every `ssh_manager._int_or_none` reader.
    """
    return v if isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= COUNT_MAX else None


# The most players, or player slots, a game server is believed to have.
COUNT_MAX = 999999
_DECIMAL_TEXT = re.compile(r"[0-9]{1,9}\Z")


def _json_capacity(v):
    """A server's capacity from gamedig: a JSON integer, or the same number written as text.

    The text half is for gamedig's Quake 3 protocol (cod), which reports `maxplayers` as the STRING
    "16". Read as None, the panel showed the LinuxGSM config's capacity instead of the one the game
    reported, and paid an hourly `sudo -u <account>` config read for it. Only the capacity: a count
    is `.players|length`, a number by construction, and one that is not stays unknown. A bool is
    not a capacity, although Python calls it an int.
    """
    if isinstance(v, str) and _DECIMAL_TEXT.match(v.strip()):
        v = int(v.strip())
    return _json_int(v)


def _gamedig_reply(server, user, cmd):
    """The JSON object a `gamedig | jq -c` run as the game user printed — only when its `ok` is true.

    None for a transport that raised, no output, output that is not JSON, and gamedig's own
    failure object, whose `ok` is false: unknown in every case, which no caller reads as zero.
    """
    import json as _json
    try:
        out, _, _ = _core.shell_as_game_user(server, user, cmd, timeout=25)
    except Exception:
        return None
    line = _last_line(out)
    if not line:
        return None
    try:
        d = _json.loads(line)
    except (ValueError, TypeError, RecursionError):
        return None
    if not (isinstance(d, dict) and d.get("ok")):
        return None      # gamedig could not read the server — unknown, NOT zero
    return d


def _bedrock_first(server, user, game_type, selfname):
    """A Bedrock server's (settled, slots): its own LAN answer or console-log count, before any gamedig query.

    settled is False when gamedig should still be asked: not a Bedrock server, a log the count
    could not be read from (bedrock.bedrock_slots' "unread"), which a RakNet server still answers
    gamedig's `mbe` for, or a read that failed. Otherwise slots is the answer, (count, max, name,
    level): all four from the server's answer, or from a counted log and server.properties; all
    None for a server LinuxGSM sees no session for (gamedig could only fail there too).
    """
    unknown = (None, None, None, None)
    if not bedrock.is_bedrock(game_type):
        return False, unknown
    state, count, mx, name, level = bedrock.bedrock_slots(server, user, selfname)
    if state == "down":
        return True, unknown
    if state != "ok":
        return False, unknown
    return True, (count, mx, name, level)


def player_count(server, user, game_type=None, port=None, query_type=None, selfname=None):
    """Best-effort CURRENT player count for a running instance, via gamedig.

    Gamedig is the same tool the empty-only daily restart uses. Returns an int, or None when the
    game isn't queryable (no gamedig type / no port) or the query fails — callers treat
    None as 'unknown' and don't block on it. gamedig is a bare command on PATH exactly
    as the restart cron invokes it (install-gamedig.sh links it in /usr/local/bin and /usr/bin).

    Minecraft Bedrock is asked over LAN discovery first, then counted from its console log
    (bedrock.py: a NetherNet server answers no gamedig query); `selfname` is its LinuxGSM script,
    mcbserver when not given.
    """
    if not _core.game_idents_ok(user):
        return None      # refused: unknown, which no caller reads as "nobody is on"
    settled, slots = _bedrock_first(server, user, game_type, selfname)
    if settled:
        return slots[0]
    gdtype = _gamedig_type(game_type, query_type)
    port = _core._r20b_query_port(port)   # a REAL inf port row is "no port", not an OverflowError
    if not gdtype or not port:
        return None
    # `{c, ok}`, not a bare `.players|length` — and `ok` is the whole point. gamedig writes its
    # FAILURE as a JSON object on stdout ({"error":"Failed all 1 attempts"}), `.players` is then
    # null, and **jq reports the length of null as 0**. So the old filter turned every failed
    # query into a confident "0 players", which is the one answer this function must never invent:
    # mod_restart_decision, _host_idle_state and the reboot-when-empty poller all read 0 as
    # "nobody is on, it is safe to act", and a stopped, firewalled or GSLT-less server produces it
    # just as readily as an empty one.
    #
    # player_slots twenty lines below has carried this guard from the start, and its comment says
    # exactly this ("a FAILED query reads as '0 players'"). This function simply never got it.
    # `c` is _core.GAMEDIG_HUMANS_JQ, not the list's length: Bedrock answers numplayers with an
    # empty list, and that list counted as a confident 0.
    jqf = '{c:%s, ok:(.players|type=="array")}' % _core.GAMEDIG_HUMANS_JQ
    cmd = (f"gamedig --type {gdtype} {gamedig_target(server, gdtype, port)} 2>/dev/null "
           f"| jq -c {_core._quote(jqf)} 2>/dev/null")
    d = _gamedig_reply(server, user, cmd)
    return None if d is None else _json_int(d.get("c"))


def player_slots(server, user, game_type=None, port=None, query_type=None, selfname=None):
    """(current, max, name) from a SINGLE gamedig query.

    Player count, the capacity the game reports (or None), and the server's own advertised in-game
    name/hostname (what players see in the server browser, or None). (None, None, None) when the
    game isn't gamedig-queryable or the query fails, so the caller can fall back to the console /
    LinuxGSM config. Never raises.

    Minecraft Bedrock is read from its console log and server.properties first, as in
    player_count; its level name fills game_map's cache the way a gamedig reply's map does.
    """
    if not _core.game_idents_ok(user):
        return None, None, None
    settled, slots = _bedrock_first(server, user, game_type, selfname)
    if settled:
        _remember_map(server, port, slots[3])
        return slots[0], slots[1], slots[2]
    gdtype = _gamedig_type(game_type, query_type)
    port = _core._r20b_query_port(port)   # as player_count
    if not gdtype or not port:
        return None, None, None
    # One query -> compact JSON {c:count, m:maxplayers, n:name, ok:<did it actually respond?>}. `ok`
    # (players is an array) distinguishes a real reply from gamedig's {"error":...} — otherwise a
    # FAILED query reads as "0 players", which both shows a bogus 0 and blocks the console fallback.
    # JSON escaping lets a server name with any character round-trip safely. The count is
    # _core.GAMEDIG_HUMANS_JQ, as in player_count.
    #
    # `p` is the MAP, from the same reply. The dashboard's map name came from a second gamedig run
    # per server (game_map below), and the metrics sampler paid a third that it threw away: three
    # `sudo -u <account>` runs, nine journal lines, where one query answers all of it. Filling
    # game_map's cache from here leaves c/m/n/ok exactly as they were.
    jqf = ('{c:%s, m:.maxplayers, n:(.name // ""), p:(.map // ""), ok:(.players|type=="array")}'
           % _core.GAMEDIG_HUMANS_JQ)
    cmd = (f"gamedig --type {gdtype} {gamedig_target(server, gdtype, port)} 2>/dev/null "
           f"| jq -c {_core._quote(jqf)} 2>/dev/null")
    d = _gamedig_reply(server, user, cmd)
    if d is None:
        _remember_map_failed(server, port)
        return None, None, None   # gamedig couldn't read the server (error / no A2S response) -> unknown
    _remember_map(server, port, d.get("p"))
    return _slots_from_reply(d)


def _slots_from_reply(d):
    """(count, max, name) from one decoded `{c, m, n, …}` gamedig reply that answered ok."""
    cur = _json_int(d.get("c"))
    mx = _json_capacity(d.get("m"))
    nm = d.get("n")
    nm = (" ".join(str(nm).split())[:120] or None) if nm else None
    return cur, mx, nm


_game_map_cache = _core.register_remote_cache({})   # {(remote_id, port): (expiry, mapname)}
_GAME_MAP_TTL = 30
# How long a lookup whose query FAILED is remembered. At _GAME_MAP_TTL a server gamedig cannot read
# (a Valheim on -crossplay answers no Steam query) cost a failing query, measured at 4.4 s and held
# inside the dashboard's metrics request, every ~36 s per open dashboard: p95 4.8 s against a p50
# of 0.38 s. The map is display only, and the player poller's reply replaces this entry as soon as
# the server answers one (_remember_map), so a server that starts answering is not held back by it.
_GAME_MAP_FAIL_TTL = 300
# How long a map the PLAYER POLLER read stays good. Longer than the poller's own period (45 s plus
# the pass), so the dashboard, which polls every 10 s, finds the poller's answer instead of running
# gamedig itself. The map is display only; in steady state it is at most one poll period old.
_GAME_MAP_FILL_TTL = 100
# One lookup per (host, port) at a time: two dashboards, or a dashboard and anything else, that
# missed the cache together used to run gamedig twice for the same answer.
_game_map_locks = _core.register_remote_cache({})
_game_map_locks_guard = threading.Lock()


def _map_text(raw):
    """A game-supplied map name made safe to show: whitespace collapsed, no angle brackets, 40 chars.

    None when `raw` is not text at all — never a map name made up from something else.
    """
    if not isinstance(raw, str):
        return None
    s = raw.strip()
    if s in ("", "null"):
        return ""
    # game-supplied text -> collapse whitespace and drop angle brackets (it's rendered as HTML)
    return " ".join(s.split()).replace("<", "").replace(">", "")[:40]


def _remember_map(server, port, raw):
    """Store the map a player poll's reply carried, for game_map to serve. Never raises."""
    val = _map_text(raw)
    if val is None:
        return
    try:
        key = (getattr(server, "id", None), int(port))
    except (TypeError, ValueError, OverflowError):   # a REAL inf port row: int() overflows
        return
    _game_map_cache[key] = (time.time() + _GAME_MAP_FILL_TTL, val)


def _remember_map_failed(server, port):
    """Record that a player poll's query got no reply, so game_map does not run its own failing query.

    A server gamedig cannot read (a Valheim on -crossplay answers no Steam query) otherwise cost the
    first dashboard after each _GAME_MAP_FAIL_TTL a failing 4.4 s query of its own (measured on the
    test host). An unexpired entry is kept: a failure never replaces a map that is still good.
    Never raises.
    """
    try:
        key = (getattr(server, "id", None), int(port))
    except (TypeError, ValueError, OverflowError):
        return
    if _cached_map(key) is None:
        _game_map_cache[key] = (time.time() + _GAME_MAP_FAIL_TTL, "")


def _map_lock(key):
    """The lock that lets one game_map lookup per key run at a time."""
    with _game_map_locks_guard:
        lock = _game_map_locks.get(key)
        if lock is None:
            lock = _game_map_locks[key] = threading.Lock()
        return lock


def _cached_map(key):
    """The unexpired cached map for `key`, or None."""
    hit = _game_map_cache.get(key)
    if hit and hit[0] > time.time():
        return hit[1]
    return None


def game_map(server, user, game_type=None, port=None, query_type=None):
    """The map/level a gamedig-queryable server is currently running, or "" if unknown/unqueryable.

    A separate, cached (~30s — maps change rarely) gamedig read, kept OUT of the player-count path so
    it can't perturb the counts. Never raises.
    """
    if not _core.game_idents_ok(user):
        return ""
    gdtype = _gamedig_type(game_type, query_type)
    port = _core._r20b_query_port(port)   # as player_count
    if not gdtype or not port:
        return ""
    key = (getattr(server, "id", None), port)
    hit = _cached_map(key)
    if hit is not None:
        return hit
    with _map_lock(key):
        # Again, under the lock: a caller that waited for another's lookup finds its answer here
        # instead of running the same query a second time.
        hit = _cached_map(key)
        if hit is not None:
            return hit
        return _lookup_map(server, user, gdtype, port, key)


def _lookup_map(server, user, gdtype, port, key):
    """Run game_map's own gamedig read and cache it — unless something fresher landed meanwhile."""
    started = time.time()
    cmd = (f"gamedig --type {gdtype} {gamedig_target(server, gdtype, port)} 2>/dev/null "
           f"| jq -r {_core._quote(_MAP_JQ)} 2>/dev/null")
    try:
        out, _, _ = _core.shell_as_game_user(server, user, cmd, timeout=25)
        line = _last_line(out)
    except Exception:
        line = ""
    answered = line.startswith("=")
    val = (_map_text(line[1:]) or "") if answered else ""
    # The player poller may have written a longer-lived entry while this query ran. That entry is
    # at least as new as this answer, so this one must not shorten it: overwriting it with a 30 s
    # expiry stamped at the START of this query sent the next dashboard poll to gamedig again.
    if _cached_map(key) is None:
        _game_map_cache[key] = (started + (_GAME_MAP_TTL if answered else _GAME_MAP_FAIL_TTL), val)
    return val


# game_map's own read: "=" and the map (one line) when gamedig answered, nothing when it did not.
# gamedig prints its failure as JSON on stdout ({"error": ...}), with no players array, so the
# marker is what tells "answered, no map" from "did not answer".
_MAP_JQ = 'if (.players|type) == "array" then "=" + ((.map // "")|tostring|split("\\n")|join(" ")) else empty end'


# How many queries one host's batched player poll runs at once, and how long each may take. The
# cap is the per-host share of what the per-server pool allowed (_PLAYER_POLL_WORKERS = 8).
_BATCH_PARALLEL = 8
_BATCH_TARGET_TIMEOUT = 20
_BATCH_END = "@@lgsm-batch-end"
# _BATCH_NODE's exit status when it could not load gamedig in-process (no package beside the
# `gamedig` command, or no GameDig class in it): the batch then prints no end marker, so the
# poller asks each server on its own through the `gamedig` command, as for any batch that did not run.
_BATCH_NO_LIB = 3

# The batch's ONE node process. Every query used to start its own `gamedig`: node plus the gamedig
# module loaded again for each target, measured at 0.37-0.45 CPU s and ~83 MB each, whatever it
# queried, and the 45 s player poll ran one per batchable server. This loads gamedig once and
# queries every target in it, _BATCH_PARALLEL at a time, each under its own deadline.
#
# Each target's reply is exactly the `gamedig` command's: the same GameDig class (bin/gamedig.js
# imports ../lib/index.js beside it, which is what this loads, found through the `gamedig` on
# PATH), a fresh instance per target (the command's port cache lives one process), the options
# its argument parser gives (every boolean flag false except stripColors, portCache and
# requestPlayers; the port as text), and on failure the same {"error": message}. A target past
# its deadline prints nothing, as the `timeout` the command ran under did. One line per answered
# target, {"k": key, "r": reply}, written by this one process, so no two lines can interleave.
# argv: the gamedig command's path, the targets [[key, type, host, port, socketTimeout|0], ...]
# as JSON, the concurrency, and the per-target deadline in ms. The script itself goes on node's
# STDIN (`node -`), not in the command: sudo logs the whole command line, and this script in it was
# ~2 KB of journal (three "command continued" lines) on every 45 s pass, most of what the panel
# logged with no page open. The "-" node leaves in argv is dropped.
_BATCH_NODE = "".join((
    'const fs=require("fs"),path=require("path"),url=require("url");',
    'const A=process.argv.slice(1);if(A[0]==="-")A.shift();const [bin,list,par,wait]=A;',
    'const base={pretty:false,debug:false,givenPortOnly:false,requestRules:false,',
    'requestRulesRequired:false,requestPlayersRequired:false,noBreadthOrder:false,checkOldIDs:false,',
    'rejectUnauthorized:false,stripColors:true,portCache:true,requestPlayers:true};',
    'const put=(k,r)=>{let o;try{o=JSON.stringify({k:k,r:r})}',
    'catch(e){o=JSON.stringify({k:k,r:{error:e instanceof Error?e.message:String(e)}})}',
    'process.stdout.write(o+"\\n")};',
    'const one=async(G,t)=>{const o=Object.assign({},base,{type:t[1],host:t[2],port:String(t[3])});',
    'if(t[4])o.socketTimeout=t[4];let q;try{q=new G(o).query(o)}catch(e){return}',
    'const r=await Promise.race([Promise.resolve(q).then(v=>v,e=>({error:e instanceof Error?e.message:e})),',
    'new Promise(d=>setTimeout(d,+wait,null))]);if(r!==null)put(t[0],r)};',
    'const run=async G=>{const T=JSON.parse(list);let i=0;',
    'const w=async()=>{while(i<T.length)await one(G,T[i++])};',
    'await Promise.all(Array.from({length:Math.max(1,Math.min(+par,T.length))},w));',
    'process.stdout.write("",()=>process.exit(0))};',
    'let lib;try{lib=url.pathToFileURL(path.join(path.dirname(fs.realpathSync(bin)),"..","lib","index.js")).href}',
    'catch(e){process.exit(%d)}' % _BATCH_NO_LIB,
    'import(lib).then(m=>{const G=m.GameDig||(m.default&&(m.default.GameDig||m.default));',
    'if(typeof G!=="function")process.exit(%d);return run(G)},()=>process.exit(%d))' % (_BATCH_NO_LIB, _BATCH_NO_LIB),
    '.catch(()=>process.exit(1));',
))


# The Players card's list, read from the same reply: the names with score (or frags) and time, as
# game._gamedig_player_list's own query asks for them.
_BATCH_LIST_JQ = ('[.players[] | {name:(.name // ""), score:(.raw.score // .score // .raw.frags // .frags // null), '
                  'time:(.raw.time // .time // null)}]')

# The player list each batch read, for the server page's Players poll: {(remote_id, port, gdtype):
# (read at, {"p": list, "c": count})}. That poll ran a gamedig of its own every other 15 s poll per
# open page, an ~85 MB node process beside the batch's, for a list the batch had just read from the
# same reply. Kept one player-poll period (45 s) plus a margin, so the poll finds the next pass's
# list before this one lapses; a pass that runs late leaves the poll to ask on its own, as before.
_batch_lists = _core.register_remote_cache({})
_BATCH_LIST_TTL = 55


def _remember_list(server, gdtype, port, reply):
    """Keep the player list a batch reply carried (see _batch_lists). Never raises."""
    if isinstance(reply.get("l"), list):
        _batch_lists[(getattr(server, "id", None), port, gdtype)] = (
            time.time(), {"p": reply["l"], "c": reply.get("c")})


def batch_list(key):
    """(read at, {"p", "c"}) of the list the last batch read for `key`, or None when none is fresh."""
    hit = _batch_lists.get(key)
    if hit and hit[0] + _BATCH_LIST_TTL > time.time():
        return hit
    return None


def _batch_target_filter():
    """The jq filter of player_slots for one `{"k": key, "r": reply}` line of a batch, tagged with its key.

    The count is _core.GAMEDIG_HUMANS_JQ, as in player_slots. It was `.players|length`, so a
    Bedrock server (an EMPTY list and numplayers 7) read as a confident 0 whenever its host had two
    or more batchable servers: the dashboard, the bots and the backup "busy" prompt said nobody was
    on, and "server emptied" fired. Polled alone, the same server read 7.

    The name and map are cut to 120 characters. The map is cut only when it is text: _map_text
    treats anything else as "no map" (null here is the same answer), and tostring would invent one.
    One jq reads every line, so a line it cannot evaluate is skipped (`try`) rather than ending the
    rest: that target alone reads unknown, as when each target had a jq of its own.

    `l` is the player list the server page's Players card shows (see _remember_list), in its own
    `try`: a list jq cannot read is no list, and never costs the target its count.
    """
    return ('.k as $k | try (.r | {k:$k, c:%s, m:.maxplayers, n:((.name // "")|tostring|.[:120]), '
            'p:((.map // "") | if type == "string" then .[:120] else null end), '
            'ok:(.players|type=="array"), l:(try %s catch null)})'
            % (_core.GAMEDIG_HUMANS_JQ, _BATCH_LIST_JQ))


# A target whose last batch query got no answer is asked with _FAILED_TARGET_MS per packet next time,
# not gamedig's 2 s: a Valheim on -crossplay answers no Steam query, and each pass waited out 2 s for
# each of the two ports gamedig tries (4.4 s measured on the test host), keeping the ~85 MB batch node
# alive for that long every 45 s. The query goes from the game's own host to its own address, where
# 500 ms per packet is long (the Minecraft reasoning above). Every _FULL_WAIT_EVERY-th consecutive
# failure is asked with the full wait again, so a server that is only slow is not kept unknown
# for more than that many passes; the first answer ends the short waits.
_FAILED_TARGET_MS = 500
_FULL_WAIT_EVERY = 10
_batch_fail_streak = _core.register_remote_cache({})   # {(remote_id, port): consecutive failed passes}


def _short_wait_ports(server, queries):
    """The ports of `queries` this pass asks with the short per-packet wait (see _FAILED_TARGET_MS)."""
    rid = getattr(server, "id", None)
    return {port for _key, _gdtype, port in queries
            if _batch_fail_streak.get((rid, port), 0) % _FULL_WAIT_EVERY}


def _note_target(server, port, answered):
    """Count a batch target's consecutive failed passes (an answer resets it)."""
    key = (getattr(server, "id", None), port)
    if answered:
        _batch_fail_streak.pop(key, None)
    else:
        _batch_fail_streak[key] = _batch_fail_streak.get(key, 0) + 1


def _target_wait_ms(gdtype, port, short):
    """The socketTimeout a batch target is given: its game's own, shortened when its port is in `short`."""
    ms = GAMEDIG_SOCKET_TIMEOUT_MS.get(gdtype, 0)
    return min(ms or _FAILED_TARGET_MS, _FAILED_TARGET_MS) if port in short else ms


def _batch_body(queries, host, short=frozenset()):
    """The shell that runs every (key, gdtype, port) query at `host` in one node process.

    ONE line: sudo logs the command it ran, and a newline in it would print as a log line of its
    own (the debug report counts these calls by the first line of that entry). _BATCH_NODE is not
    in it: the caller hands it to node on stdin (`node -`), so sudo does not log it. The end marker is
    printed whenever the run got as far as asking (no `gamedig` command at all is every target
    unknown, as before), and NOT when node could not load gamedig: see _BATCH_NO_LIB.

    HOME is `/` for the whole body. The batch runs as ONE game account but reports on every server of
    the host, and jq sources `$HOME/.jq` into every program it runs (falling back to the passwd home
    when HOME is unset), so that account's `~/.jq` could redefine `length` or `type` and decide the
    player counts, names and lists read for the other accounts' servers. `/.jq` is root's to create.
    node gets the same HOME, so a bare `require` could never fall back to `~/.node_modules` either.
    """
    import json as _json
    targets = [[int(key), gdtype, host, int(port), _target_wait_ms(gdtype, port, short)]
               for key, gdtype, port in queries]
    groups = (len(queries) + _BATCH_PARALLEL - 1) // _BATCH_PARALLEL
    return (f"export HOME=/; g=$(command -v gamedig) || {{ echo {_BATCH_END}; exit 0; }}; "
            f"timeout -k 5 {groups * _BATCH_TARGET_TIMEOUT + 5} node - "
            f"\"$g\" {_core._quote(_json.dumps(targets, separators=(',', ':')))} {_BATCH_PARALLEL} "
            f"{_BATCH_TARGET_TIMEOUT * 1000} 2>/dev/null | jq -c {_core._quote(_batch_target_filter())} "
            f"2>/dev/null; [ \"${{PIPESTATUS[0]}}\" = {_BATCH_NO_LIB} ] || echo {_BATCH_END}")


def _batch_queries(targets):
    """The (key, gdtype, port) a batch can query, from (key, game_type, port, query_type) rows."""
    out = []
    for key, game_type, port, query_type in targets:
        gdtype = _gamedig_type(game_type, query_type)
        # _r20b_query_port, as every other gamedig reader: a bare int() turned a fractional REAL
        # port (27015.5, a hand edit) into 27015 and queried that neighbour as this server, and
        # raised on REAL infinity. None (no port to query) is skipped below.
        port = _core._r20b_query_port(port)
        try:
            key = int(key)
        except (TypeError, ValueError, OverflowError):
            continue
        if gdtype and port:
            out.append((key, gdtype, port))
    return out


def _batch_replies(out):
    """{key: decoded reply} from a batch's output, or None when it did not run to its end."""
    lines = [ln.strip() for ln in (out or "").splitlines() if ln.strip()]
    if not lines or lines[-1] != _BATCH_END:
        return None      # the positive token: no end marker is no reading, never "nobody answered"
    replies = {}
    for ln in lines[:-1]:
        d = _batch_reply(ln)
        if d is not None:
            replies[d["k"]] = d
    return replies


def _batch_reply(line):
    """One decoded batch line carrying an integer key `k`, or None."""
    import json as _json
    try:
        d = _json.loads(line)
    except (ValueError, TypeError, RecursionError):
        return None
    key = d.get("k") if isinstance(d, dict) else None
    return d if isinstance(key, int) and not isinstance(key, bool) else None


def player_slots_batch(server, user, targets):
    """player_slots for several servers on ONE host, in one command run as one game account.

    `targets` is [(key, game_type, port, query_type)]; `user` is the account the queries run as.
    gamedig only sends packets and reads no file, so any one game account can query every game on
    the host — which turns one `sudo -u <account>` (three journal lines) per server per poll into
    one per host. The caller picks the account; see monitoring._batch_account for which may be used.

    Returns {key: (count, max, name)}, with (None, None, None) for a target that did not answer ok
    (unknown, as player_slots says it), or None when the batch itself did not run: the account was
    refused, the transport failed or timed out, the end marker is missing. None means "ask each
    server on its own", never "every server is empty". Never raises.
    """
    if not _core.game_idents_ok(user):
        return None
    queries = _batch_queries(targets)
    if not queries:
        return None
    groups = (len(queries) + _BATCH_PARALLEL - 1) // _BATCH_PARALLEL
    try:
        body = _batch_body(queries, _core._gamedig_host(server), _short_wait_ports(server, queries))
        out, _, rc = _core.shell_as_game_user(server, user, body, stdin_text=_BATCH_NODE,
                                              timeout=groups * (_BATCH_TARGET_TIMEOUT + 5) + 5)
    except Exception:
        return None
    replies = _batch_replies(out) if rc == 0 else None
    if replies is None:
        return None
    result = {}
    for key, gdtype, port in queries:
        d = replies.get(key)
        _note_target(server, port, bool(d and d.get("ok")))
        if not (d and d.get("ok")):
            _remember_map_failed(server, port)
            result[key] = (None, None, None)
            continue
        _remember_map(server, port, d.get("p"))
        _remember_list(server, gdtype, port, d)
        result[key] = _slots_from_reply(d)
    return result


def player_count_via_lgsm_query(server, user, selfname, fallback_port=None, cached=False):
    """Player count using the game's OWN LinuxGSM query settings.

    This covers games the panel's built-in gamedig map doesn't. Reads querymode/querytype/queryport
    from the merged LinuxGSM config and, when LinuxGSM queries the game with gamedig (querymode 2
    or 3), runs gamedig with LinuxGSM's own type. `fallback_port` (the port the panel already knows)
    is used when the query port isn't in the LinuxGSM .cfg — e.g. Minecraft keeps it in
    server.properties. Returns int, or None when LinuxGSM has no gamedig query for the game
    (querymode 1 = session only, e.g. Factorio; 4 = gsquery and 5 = a TCP connect, neither of which
    counts players) or the query fails. None => 'unknown', which the reboot poller treats as 'don't
    reboot'. querytype is charset-sanitised and the port is an int, so nothing user/config-supplied
    reaches the shell unchecked.

    `cached=True` (the player poller) reuses settings read in the last _LGSM_QUERY_TTL seconds.
    """
    vals = (_lgsm_query_settings(server, user, selfname) if cached
            else _read_lgsm_query_settings(server, user, selfname))
    if vals is None:
        return None      # the config could not be read — unknown, and unknown is not "0 players"
    target = _lgsm_gamedig_target(vals, fallback_port)
    if target is None:
        return None
    qtype, qport = target
    # The `ok` key, for the third time in this file. gamedig writes its FAILURE to stdout as a JSON
    # object -- {"error":"Failed all 1 attempts"} -- so `.players` is null, and jq reports the
    # length of null as 0. A bare `.players|length` therefore turns every dropped query into a
    # confident "0 players": measured, `echo '{"error":"..."}' | jq -r '.players|length'` prints 0
    # with rc 0. That is the one answer this function must never invent, and its own docstring
    # promises it does not ("or the query fails. None => 'unknown', which the reboot poller treats
    # as 'don't reboot'"). player_slots has carried this guard from the start and player_count
    # gained it later; this one never got it. The count is _core.GAMEDIG_HUMANS_JQ, as there.
    jqf = '{c:%s, ok:(.players|type=="array")}' % _core.GAMEDIG_HUMANS_JQ
    cmd = ("gamedig --type %s %s 2>/dev/null | jq -c %s 2>/dev/null"
           % (qtype, gamedig_target(server, qtype, qport), _core._quote(jqf)))
    d = _gamedig_reply(server, user, cmd)
    return None if d is None else _json_int(d.get("c"))


# LinuxGSM's query settings for one instance, as last READ: {(remote_id, user, selfname): (expiry,
# vals)}. They are static config, and the player poller asked for them on every 45 s pass of every
# server gamedig could not read: a `sudo -u <account>` config read each time, forever, for a game
# such as Factorio (querymode 1) whose answer was always "no network query". A read that failed is
# never stored, so it is retried on the next pass.
_lgsm_query_cache = _core.register_remote_cache({})
_LGSM_QUERY_TTL = 600


def _lgsm_query_settings(server, user, selfname):
    """{querymode, querytype, queryport, port} from the LinuxGSM config, cached; None if unreadable."""
    key = (getattr(server, "id", None), user, selfname)
    hit = _lgsm_query_cache.get(key)
    if hit and hit[0] > time.time():
        return dict(hit[1])
    vals = _read_lgsm_query_settings(server, user, selfname)
    if vals is None:
        return None
    _lgsm_query_cache[key] = (time.time() + _LGSM_QUERY_TTL, dict(vals))
    return vals


def _read_lgsm_query_settings(server, user, selfname):
    """The four query settings, read now; None when the config could not be read."""
    try:
        return files.lgsm_get_values(server, user, selfname,
                                     ["querymode", "querytype", "queryport", "port"])
    except Exception:
        return None


_LG265_GAMEDIG_QUERYMODES = frozenset(("2", "3"))


def _lgsm_gamedig_target(vals, fallback_port):
    """(querytype, queryport) when LinuxGSM queries this game with gamedig, else None.

    LinuxGSM's querymodes (command_monitor.sh fn_monitor_loop, the same from v26.4.0 to v26.5.0): 2
    is gamedig then gsquery, 3 gamedig only, 4 gsquery, 5 TCP; its own player count
    (check_players_online.sh) uses gamedig for 2 and 3. querymode 3 was read here as the legacy
    gsquery, so fivem, bfv, samp, eco, xnt and mta never had a count.
    """
    if (vals.get("querymode") or "").strip() not in _LG265_GAMEDIG_QUERYMODES:
        return None
    # Never starting with `-` or `_`, as _gamedig_type strips the panel's own override: the cfg is
    # the game account's to write, and `querytype="--debug"` reached gamedig as an option.
    qtype = re.sub(r"[^A-Za-z0-9_-]", "", (vals.get("querytype") or "").strip()).lstrip("-_")[:40]
    qport = _lgsm_query_port(vals, fallback_port)
    if not qtype or not qport.isdecimal():
        return None
    return qtype, qport


def _lgsm_query_port(vals, fallback_port):
    """The query port: LinuxGSM's queryport, else its port, else the one the panel already knows."""
    return ((vals.get("queryport") or "").strip() or (vals.get("port") or "").strip()
            or str(fallback_port or "").strip())


def write_root_crontab(server, content, expected, timeout=30):
    """Install `content` as root's crontab on `server`, only while the current one hashes to `expected`.

    Two-sided like _core.write_root_file: locally the helper's root-crontab-write takes the content
    on stdin (never a command line) and checks every line itself; elsewhere (a remote, or the panel's
    host before its helper is installed) the same check runs in
    privileged.remote_root_crontab_write_command, the content travels base64, and run_command
    escalates it as it does every verb's shell form. rc 3 on either side means root's crontab changed
    since it was read, and nothing was written.
    """
    if _core.is_local_server(server) and _core.helper_present():
        return _core._exec_local_argv(_priv.helper_argv("root-crontab-write", [expected]), timeout=timeout,
                                      stdin_text=content)
    return _core.run_command(server, _core._R19A_C_LOCALE + _priv.remote_root_crontab_write_command(
        content, expected), timeout=timeout, sudo=True)
