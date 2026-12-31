"""Adding, installing, editing and uninstalling game servers.

Moved out of register_routes() verbatim — see panel/routes/__init__.py for why.
"""
from types import SimpleNamespace
from flask import (flash, jsonify, redirect, render_template, request, url_for)
from flask_login import (current_user, login_required)
from panel.core.panel_state import (_install_jobs, _install_lock, forget_rows, r36j_route_job, r36j_route_jobs)
from panel.db.models import (_NO_BIRTH, GameServer, RemoteServer, RowReplaced, claim_row,
    db, row_birth, row_label, same_row)
from panel.ops import (backup as bk)
from panel.services import (lgsm_data)
from panel.services import lgsm_players as _lgp
from panel.services.port_check import held_ports
from panel.ops.ssh_manager import (GMOD_CONTENT_GAMES, GMOD_CONTENT_SIZES,
    _remote_listening_ports, detect_game_ports, ensure_content_user, ensure_persistent_bans,
    game_engine as sm_game_engine, gmod_mount_setup, install_game_cron,
    INSTALL_FAILURE_FINAL, LGSM_EXIT_MARK, classify_install_failure, install_game_dependencies,
    install_gmod_content, lgsm_exit_status, lgsm_fail_lines,
    lgsm_write_config, parse_missing_deps,
    remote_ufw_allow_game_ports, remote_ufw_close_by_name, remote_ufw_close_game_port,
    set_autostart)
# Reached through the MODULE, not bound by name: these are the seams the test suite
# monkeypatches. `from x import f` copies the function object, so a stub on the source
# module would never be seen — attribute access resolves at call time and is stable
# however the handler moves.
from panel.ops import ssh_manager as _sm
from panel.security.auth import (INSTALL_SERVER, MANAGE_SERVERS, UNINSTALL_SERVER,
    accessible_remote_ids, get_game, get_remote, log_action, permission_required,
    server_access_required)
from panel.security.account_guard import step_up_required
import json
import shlex
import threading
import time
from panel.core import i18n
from panel.core.http import (_form_err, _form_ok, _log_and_generic, _wants_json)
from panel.core import terminal
from panel.core.validation import (GAME_TYPE_RE, INSTANCE_NAME_RE, MAX_PORT, MIN_PORT,
    SAFE_LABEL_RE, _port_or)
from app import (PortScanUnreadable, _extract_start_error, _log, _port_span, _prune_jobs,
    _resolve_source_aux_ports, _sync_toggles_from_cron, game_os_unsupported, load_game_list,
    resolve_free_port)
from panel.routes import databases as _dbr
from panel.routes._shared import (INVALID_ACCOUNT_NAME, _looks_installed, _notify_servers_changed,
    _r39a_wipe_running, _record_game_clock, grs_or_wipe_sentence, privileged_accounts, UNINSTALL_EXCLUDES)

# Serializes the install "slot" allocation (pick a free port → reject a duplicate name → create the
# row). resolve_free_port yields on an SSH scan, so without this two concurrent installs on the same
# remote could both pick the same port or both pass the duplicate-name check before either commits.
#
# Defined here, not in app.py: this module is the only thing that takes it, and a module-private
# name with no use inside its OWN module reads as dead to CodeQL however many other modules import
# it (py/unused-global-variable). The lock is only correct as a single shared object, so there is
# exactly one definition and no one else may make another.
_install_alloc_lock = threading.Lock()



def _account_not_resolvable_yet(text, user):
    """True when sudo could not resolve an account created a moment ago (the install retries).

    Classic sudo says "unknown user x"; sudo-rs, which is /usr/bin/sudo on Ubuntu 26.04, says "user
    'x' not found" — and the retry never fired there.
    """
    return "unknown user" in text or ("user '%s' not found" % user) in text

def scpsl_eula_payload():
    """The python3 -c payload that accepts the SCP:SL EULA for a game account.

    LocalAdmin refuses to start without it and asks, inside a tmux session nothing can type into.
    Module-level so the test can assert on what is actually SENT: the gates for this used to grep
    manage_servers.py for "EulaAccepted", which also appears in the comment that explains it, so
    all four passed with the write deleted.
    """
    return (
        "import json,io,os,datetime;"
        "p=os.path.expanduser('~/.config/SCP Secret Laboratory/config/"
        "localadmin_internal_data.json');"
        "os.makedirs(os.path.dirname(p),exist_ok=True);"
        "d=json.load(io.open(p,encoding='utf-8-sig')) if os.path.exists(p) else {};"
        "d['EulaAccepted']=datetime.datetime.now(datetime.timezone.utc)"
        ".strftime('%Y-%m-%dT%H:%M:%S.%f0Z');"
        "io.open(p,'w',encoding='utf-8').write(json.dumps(d))"
    )


def scpsl_seed_config_payload(port):
    """The shell that seeds LocalAdmin's PER-PORT config from the one LinuxGSM ships.

    SCP:SL keeps config under config/<port>/, and a port with no config makes LocalAdmin print its
    settings and ask "edit/keep" — which nothing answers inside tmux, so the start hangs for ever.
    The panel assigns a free port rather than the game's default, so it walks into this on EVERY
    install. `[ -f ... ] ||` so an existing config is never overwritten.
    """
    return ('d="$HOME/.config/SCP Secret Laboratory/config/%d"; mkdir -p "$d"; '
            '[ -f "$d/config_localadmin.txt" ] || '
            'cp "$HOME/lgsm/config-default/config-game/config_localadmin.txt" '
            '"$d/config_localadmin.txt" 2>/dev/null; true' % int(port))


def readable_reason(detail):
    r"""One tidy line out of a tool's last words: ANSI stripped, whitespace collapsed.

    LinuxGSM and SteamCMD colour their output, so the last 300 bytes of a failed install is
    mostly escape sequences and column padding — which is what the panel showed, verbatim:

        info...\x1b[0mOK \x1b[0mERROR! Failed to install app '222860' (Invalid platform)
        \x1b[0mUnloading Steam API...\x1b[0mOK \x1b[0m\x1b[31mFailure!\x1b[0m Installing l4d2server

    A module-level function rather than a line inside the _fail closure, so a test can drive the
    real thing: rebuilding this expression in the test file passes with the production copy
    deleted, which is what it did.
    """
    return " ".join(terminal.strip_escapes(detail or "").split())


def record_install_failure(row, name, detail="", retryable=True, explained=False):
    """Write a failed install onto `row`: the reason, whether a retry can help, AND the status.

    All three together, because the UI reads them together. Only the step-4 path used to set the
    status, so an install that died earlier — a bad game type, an unreachable host during LinuxGSM
    setup, an unhandled exception — left the row at "installing" with a reason beside it that
    nothing would ever show. The banner, Retry, Remove, the console redirect and Files & Config
    are ALL keyed on status == "failed", and /delete refuses a row that says it is installing, so
    that row could not even be removed. A comment here used to claim the status poll would flip
    it; it does not — api.py skips "installing" and "configuring" rows precisely so that a poll
    cannot end a live install early.

    `explained` means `name` IS the whole explanation, so the raw tail is not appended: the tail is
    the tool's own last word and the tool is sometimes wrong (LinuxGSM ends an "Invalid platform"
    failure by pointing at the host, which is not the problem).

    Returns the reason written, so the caller can log it.

    The reason is written twice: install_error is the English (logs, the audit trail and the debug
    report read it), and install_error_i18n is how it was built, which the dashboard and Retry
    translate for whoever is looking. The step name is a fixed English phrase, kept as a Sentence
    so it is translated whole; a host's raw tail stays as it was written.
    """
    step = name if isinstance(name, (i18n.Sentence, i18n.Sentences)) else i18n.Sentence(str(name))
    said = step if (explained or not detail) else i18n.Sentence("{step}: {detail}", step=step, detail=detail)
    said = _r26b_keep_left_account(row, said)
    reason = str(said)[:1000]
    row.install_error = reason
    row.install_error_i18n = json.dumps(i18n.sentence_record(said), ensure_ascii=False)
    row.install_retryable = bool(retryable)
    row.installed = False
    row.status = "failed"
    return reason


def _r26b_keep_left_account(row, said):
    """`said`, still saying the account is left alone when the row's last failure promised that.

    A step-1 refusal of an account found on the host (_R25B_FOUND_*) tells the operator that
    removing the server leaves the account as it is, and _r25b_left_account reads that promise
    from the recorded reason. A retry that then failed differently (the host did not answer, a
    crash) wrote only its own reason, the marker was gone, and Remove ran `userdel -r -f` on the
    account. Carried on until an install gets past it: this process creating the account, or
    finishing (which clears the record).
    """
    try:
        if (not _r25b_left_account(row) or _r25b_names_found_refusal(i18n.sentence_record(said))
                or (row.remote_id, row.short_name) in _accounts_created):
            return said
    except Exception:
        _log.debug("could not read the row's earlier install failure", exc_info=True)
        return said
    return i18n.Sentences(said, i18n.Sentence(_R25B_FOUND_UNCONFIRMED, name=row.short_name))


def _r26b_clear_for_retry(gs):
    """Clear a failed row's reason as a retry starts: "installing" again, retryable.

    The reason's record is kept while it holds a step-1 promise to leave a found account alone: a
    retry that fails differently must still keep it (_r26b_keep_left_account). install_error is what
    shows a reason, so clearing it alone hides the old one.
    """
    gs.install_error, gs.install_retryable = "", True
    if not _r25b_left_account(gs):
        gs.install_error_i18n = None


def _r28b_drop_left_account(gs, remote_id, short_name):
    """Forget a kept "found an account, left it alone" record once step 1 made the account itself.

    _r26b_clear_for_retry keeps that record through a retry, and _r26b_keep_left_account stops
    carrying it only while _accounts_created remembers this process made the account. That set
    dies with a restart: a retry that created the account and was then cut short (the daily
    self-update restart) left the old promise on the row, and Remove then kept the panel's own
    account on the host and said the panel had not created it. Written to the row as soon as the
    account is the panel's, so no restart can bring the promise back.
    """
    if (remote_id, short_name) in _accounts_created and _r25b_left_account(gs):
        gs.install_error_i18n = None
        db.session.commit()


def decide_port_adoption(real_port, cur_port, panel_ports, live_ports):
    """Should the install adopt the port LinuxGSM reports? -> (adopt, taken_by, unreadable).

    `taken_by` is a phrase for the user naming WHO holds the port, and is set only when a holder
    was actually identified; (False, None, False) just means there is nothing to adopt.
    `unreadable` is the separate third answer: the scan that would have told us never answered.

    Three values, not two, because the third answer used to be carried only in `taken_by`'s
    WORDING — "something the panel could not check for" — and the caller could not tell it apart
    from a real holder. It then printed "it wants port X, which something the panel could not
    check for already uses", logged the same, and wrote an `install_complete success=False
    ... clashes with` audit entry: a statement about the host that the line above had just
    established it could not make. A read that failed is not a reading.

    The panel's own table is only HALF of "is this port free". The other half is what is actually
    listening on the host — a hand-installed server, a container, anything never imported through
    /discover. Asking only the table turns a lookup MISS into the measured fact "nobody has it",
    and adopting a foreign process's port makes every status answer read ITS socket: a server that
    never bound anything is then reported online, permanently.

    Nothing of OURS can be listening when this runs — the first start comes later in the install —
    so anything holding real_port at that moment is someone else.

    Three answers, not two, because a scan that FAILED is not an empty one:

        live_ports() is None   could not look -> keep the port the panel allocated, the only one
                               it knows to be free
        real_port in it        taken by something that is not us
        otherwise              free, adopt it

    `live_ports` is a callable so the SSH round trip only happens when the table cannot answer.
    `panel_ports` maps port -> name for the OTHER servers on this host.
    """
    if not real_port or real_port == cur_port:
        return False, None, False
    other = panel_ports.get(real_port)
    if other:
        return False, i18n.Sentence("'{name}' on this host", name=other), False
    live = live_ports()
    if live is None:
        return False, None, True
    if real_port in live:
        return False, i18n.Sentence("another process on this host"), False
    return True, None, False


# (remote_id, account) pairs THIS process created with user-create during an install. It is the
# one piece of evidence that lets step 1 delete a half-finished account: the old job deleted ANY
# existing account whose home had no linuxgsm.sh — `userdel -r` and an `rm -rf` of the home, as
# root — which is every login on a host that is not a LinuxGSM one. INSTANCE_NAME_RE is a username
# grammar, not an ownership check, so typing "ubuntu" (or any admin or service account) into the
# install form ran exactly that against it, then bound the new row to the account so every later
# game action, file-manager action and uninstall reached it too. In memory, so a restart loses it:
# a retry after one keeps an account that HAS its linuxgsm.sh (step 1 reuses it as it is) and
# REFUSES one that does not — it neither deletes nor installs into an account it cannot prove it
# made. Its refusal names the way on (delete the leftover account on the host, after which the
# retry creates it afresh, or remove the server). Rebuilding it automatically after a restart
# would need this evidence persisted on the GameServer row, not a guess from the host.
_accounts_created = set()

# GameServer ids an uninstall is working on, from its checks to its row delete. Guarded by
# _install_lock, which _queue_install_job takes too — see _claim_uninstall.
_uninstalling = set()


def host_account_state(remote, name):
    """Does account `name` exist on `remote`? "exists", "absent", or None when nobody answered.

    Three answers, because a failed read is not "absent": run_command over tailscale or the local
    transport returns ("", ..., -1) instead of raising, and the old caller read that as "no such
    account" one line above creating (or, before that, deleting) one. Paramiko RAISES for the
    same condition, so a raise is the same third answer here rather than a 500 from the route.
    """
    try:
        out, _, _ = _sm.run_command(
            remote, "id %s >/dev/null 2>&1 && echo EXISTS || echo NOTEXISTS" % shlex.quote(name),
            timeout=10, sudo=False)
    except Exception:
        # The name is not logged: it arrives from the request (py/log-injection), and the
        # traceback already says which probe failed.
        _log.debug("account probe failed", exc_info=True)
        return None
    last = ((out or "").strip().splitlines() or [""])[-1].strip()
    if last == "EXISTS":
        return "exists"
    if last == "NOTEXISTS":
        return "absent"
    return None


def prepare_install_account(remote, remote_id, short_name, fresh):
    """Step 1 of the install job: make sure the game account is one the panel may install into.

    -> (ok, reason, retryable). Nothing is deleted unless this process created the account.

    `fresh` is a first install, which the route only lets through for a name with NO account on
    the host — so an account found here appeared since, and is not ours to touch or to use. A
    retry (`fresh` False) finds the account an earlier attempt made. It is used as it is when its
    linuxgsm.sh is there (a LinuxGSM account: what /discover would import). One without is rebuilt
    when _accounts_created says this process made it; otherwise the panel cannot tell a leftover
    of its own from somebody's login, and it refuses rather than delete or install into it. Every
    return code that decides the next step is read, so a failed userdel or useradd stops the
    install instead of carrying on into whatever account is there.
    """
    state = host_account_state(remote, short_name)
    if state is None:
        return False, i18n.Sentence("Couldn't check whether an account named '{name}' already exists — the "
                                    "host did not answer. Nothing was changed on it.", name=short_name), True
    key = (remote_id, short_name)
    if state == "exists":
        verdict = _existing_account_verdict(remote, key, fresh)
        if verdict is not None:
            return verdict
    c_out, c_err, c_rc = _sm.create_game_user(remote, short_name, timeout=15)
    if c_rc != 0:
        return False, i18n.Sentence("Couldn't create the account '{name}': {why}", name=short_name,
                                    why=readable_reason(c_err or c_out or "useradd failed")[-200:]), True
    with _install_lock:
        _accounts_created.add(key)
    time.sleep(0.3)
    return True, "", True


# Step 1's two refusals of an account it found on the host and never used. Uninstalling such a
# row must not delete the account (_r25b_left_account): it is not one the panel made, or not one
# it can confirm it made. They used to send the operator to Remove, and Remove ran
# `userdel -r -f` on exactly that account, home and all.
_R25B_FOUND_FRESH = ("An account named '{name}' already exists on this host, and the panel only installs into an "
                     "account it creates itself. It has been left alone — remove this server (that leaves the "
                     "account on the host as it is) and pick a different name.")
_R25B_FOUND_UNCONFIRMED = ("The account '{name}' is on this host but has no LinuxGSM install, and the panel can't "
                           "confirm it created it (it may have restarted since), so it won't delete it or install "
                           "into it. If it is this install's leftover, delete the account on the host yourself and "
                           "retry; removing this server leaves the account on the host as it is.")
# ...and the same two as rows written before they were reworded record them.
_R25B_FOUND_TEMPLATES = frozenset((
    _R25B_FOUND_FRESH, _R25B_FOUND_UNCONFIRMED,
    "An account named '{name}' already exists on this host, and the panel only installs into an account it "
    "creates itself. It has been left alone — remove this server and pick a different name.",
    "The account '{name}' is on this host but has no LinuxGSM install, and the panel can't confirm it created "
    "it (it may have restarted since), so it won't delete it or install into it. If it is this install's "
    "leftover, delete the account on the host and retry, or remove the server (which deletes the account) "
    "and install again."))
_R25B_LEFT_ACCOUNT_WHY = i18n.Sentence("its install found the account already on the host and never used it")


def _r25b_names_found_refusal(rec, depth=0):
    """Whether a sentence record (i18n.sentence_record) holds one of _R25B_FOUND_TEMPLATES."""
    if depth > 8:
        return False
    if isinstance(rec, dict):
        return rec.get("t") in _R25B_FOUND_TEMPLATES or any(
            _r25b_names_found_refusal(v, depth + 1) for v in rec.values())
    if isinstance(rec, list):
        return any(_r25b_names_found_refusal(v, depth + 1) for v in rec)
    return False


def _r25b_left_account(gs):
    """Whether this row's install stopped at step 1, refusing an account it found on the host.

    Read from install_error_i18n, which record_install_failure writes with the refusal's template
    (nested under the step's "{step}: {detail}"), so no schema change is needed. Anything that
    cannot be read is not this case, and the uninstall goes on to its other checks.
    """
    if gs.installed or not gs.install_error_i18n:
        return False
    try:
        rec = json.loads(gs.install_error_i18n)
    except (TypeError, ValueError):
        return False
    return _r25b_names_found_refusal(rec)


def _existing_account_verdict(remote, key, fresh):
    """Step 1 for an account that is already on the host: use it, rebuild it, or refuse.

    Returns prepare_install_account's answer, or None once the half-finished account this process
    made has been removed, so the caller goes on to create it afresh. `key` is
    (remote_id, short_name).
    """
    short_name = key[1]
    if fresh:
        return False, i18n.Sentence(_R25B_FOUND_FRESH, name=short_name), False
    # Probed AS the account: only that user can read a 0750 home. A probe that fails (rc != 0,
    # or no answer) is no evidence either way: it was taken as "its linuxgsm.sh is there", and the
    # install went on into an account nobody had looked at. It stops instead, retryable.
    chk, _, chk_rc = _sm.read_as_game_user(
        remote, short_name,
        "test -x /home/%s/linuxgsm.sh && echo EXISTS || echo NOTEXISTS" % short_name,
        timeout=10)
    said = ((chk or "").strip().splitlines() or [""])[-1].strip() if chk_rc == 0 else ""
    if said == "EXISTS":
        return True, "", True             # its linuxgsm.sh is there
    if said != "NOTEXISTS":
        return False, i18n.Sentence("Couldn't check the existing account '{name}' — the host did not answer. "
                                    "Nothing was changed on it.", name=short_name), True
    with _install_lock:
        ours = key in _accounts_created
    if not ours:
        return False, i18n.Sentence(_R25B_FOUND_UNCONFIRMED, name=short_name), True
    # A half-finished account an earlier attempt of THIS process made: rebuild it clean. Two
    # verbs, and the home path is built by the helper from the validated name.
    _remove_account_crontab(remote, short_name)
    _, d_err, d_rc = _sm.run_privileged(remote, "user-delete", [short_name], timeout=15,
                                        merge_stderr=False)
    if d_rc != 0:
        return False, i18n.Sentence("Couldn't remove the half-finished account '{name}' to start again: {why}",
                                    name=short_name, why=readable_reason(d_err or "userdel failed")[-200:]), True
    _sm.run_privileged(remote, "user-remove-home", [short_name], timeout=15,
                       merge_stderr=False)
    with _install_lock:
        _accounts_created.discard(key)
    return None


def register(app):
    """Register the game-server routes: the pages, install and retry, uninstall and edit."""
    _register_pages(app)
    _register_install(app)
    _register_uninstall_and_edit(app)
    # The install page's game tiles, and the Schedule tab's wipe card (Rust, and the Minecraft / Factorio world reset) with its sweep.
    from panel.routes import game_icons as _cmpd_icons, game_restore as _grs, wipe_schedule as _cmpd_wipe
    _cmpd_icons.register(app)
    _cmpd_wipe.register(app)
    # The sweep that settles a restore a panel restart cut off (its route is registered with the backups).
    _grs.start_recovery(app)
    # ...and the one that removes the part files of backup uploads a restart cut off.
    from panel.routes import backup_upload as _bup
    _bup.start_sweep(app)


def _register_pages(app):
    """The /servers/manage redirect and the install form."""
    @app.route("/servers/manage")
    @login_required
    @permission_required(MANAGE_SERVERS, INSTALL_SERVER)
    def manage_servers():
        """Kept as a REDIRECT, not deleted.

        The server list folded into the dashboard: the two pages showed seven of the same eight
        columns and shared no code at all — doAction vs msrvAction, sortDashCol vs sortServers —
        so one of them was a second implementation of the other, drifting on its own.

        The route stays because the URL is in people's bookmarks, in the sidebar's muscle memory,
        and in any link anyone has shared. A 302 costs nothing; a 404 is a support question.
        """
        return redirect(url_for("index"))

    @app.route("/servers/install")
    @login_required
    @permission_required(INSTALL_SERVER, MANAGE_SERVERS)
    def install_server_page():
        """The install form, on its own page.

        It used to sit on /servers/manage above the list of servers you already have — 631px of
        mostly-empty selects for a thing you do once, ahead of the thing you came for. Same
        permission pair as the POST it submits to, so reaching the form and using it are one
        decision rather than two that can drift.
        """
        _my = accessible_remote_ids(current_user)
        remotes = [r for r in RemoteServer.query.all() if r.id in _my]
        # Only downloadable games: the target host is not chosen yet, so mount-only content that
        # may already be present cannot be known here. Same reasoning as the old inline form.
        gmod_games = [{"key": k, "label": v[0], "size": GMOD_CONTENT_SIZES.get(k, "")}
                      for k, v in GMOD_CONTENT_GAMES.items() if v[1] is not None]
        # lgsm_status so the "no games" warning can say WHY rather than guessing at GitHub —
        # a DNS failure, an HTTP 403, a response that was not a CSV and a read-only data/ all
        # look identical from the template otherwise.
        return render_template("install_server.html", remotes=remotes,
                               games=load_game_list(), gmod_games=gmod_games,
                               lgsm_status=lgsm_data.status())


def _register_install(app):
    """Install a server, and retry a failed install: the two routes that start the install job."""
    _run_install_job = _install_job_runner(app)

    @app.route("/servers/add", methods=["POST"])
    @login_required
    @permission_required(INSTALL_SERVER, MANAGE_SERVERS)
    def install_game_server():
        remote_id = request.form.get("remote_id", type=int)
        game_type = request.form.get("game_type", "").strip().lower()
        server_name = request.form.get("server_name", "").strip().lower()
        port = request.form.get("port", "27015").strip()
        remote = get_remote(remote_id)

        # SECURITY: game_type and server_name become Linux users / paths / root shell
        # arguments during install — validate strictly to prevent command injection.
        _refused = _install_form_refusal(remote, game_type, server_name)
        if _refused is not None:
            return _refused

        # Canonical LinuxGSM server name — always "{shortname}server".
        lgsm_name = f"{game_type}server"
        short_name = server_name or lgsm_name

        desired_port = _desired_install_port(game_type, port)
        if desired_port is None:
            return _form_err(i18n.tr("Port must be a number between {lo} and {hi}.", lo=MIN_PORT,
                                     hi=MAX_PORT), "manage_servers")

        # Allocate the install "slot" atomically: pick a free port, reject a duplicate name and
        # create the row under one lock. resolve_free_port yields on an SSH scan, so without the
        # lock two concurrent installs on the same remote could pick the same port or both clear the
        # duplicate-name check before either committed.
        with _install_alloc_lock:
            final_port, port_changed, _refused = _pick_install_port(remote, remote_id, desired_port,
                                                                    game_type)
            if _refused is not None:
                return _refused

            # Name conflict: if the user TYPED the name it's a real conflict; if they left it blank
            # (using the "{game}server" default), auto-suffix a number so leaving it blank always
            # works — the same courtesy the port gets above.
            short_name, name_changed, _n, _refused = _dedupe_install_name(remote_id, short_name,
                                                                          server_name, lgsm_name)
            if _refused is not None:
                return _refused
            # ...and on the HOST. The name becomes the Linux account the install creates, runs
            # LinuxGSM as, and that every later game action, file edit and uninstall acts on — so
            # an account that already exists there (an admin login, a service account, "root")
            # is someone else's, whatever the table says. The job used to find it, delete it as
            # a "half-finished leftover" when its home had no linuxgsm.sh, and bind the row to it.
            # A typed name is refused; the default name skips past it, the same courtesy as above.
            short_name, _skipped, _refused = _r31b_free_host_name(
                remote, (short_name, host_account_state(remote, short_name)), server_name,
                (remote_id, lgsm_name, _n))
            name_changed = name_changed or _skipped
            if _refused is not None:
                return _refused
            # The reboot check again, right before the row: _install_form_refusal asked it before
            # the port scan and the account probes above, which are SSH and yield. A clean reboot of
            # this host started in that window ran its census before the "installing" row existed,
            # and its plan skips installing rows, so the host was rebooted under the install. Nothing
            # yields from here to the commit: a reboot registered after this check runs its census
            # after the row exists, and the row holds it (_r35b_reboot_hold).
            _refused = _reboot_refusal(remote)
            if _refused is not None:
                return _refused

            # Create the DB row up-front in the "installing" state, then run the WHOLE
            # install in a background job with live step-by-step progress (polled by the
            # Game Servers page — mirrors the VPS bootstrap progress). The route returns
            # immediately so the browser never waits on the long download.
            gs = _create_install_row(remote_id, server_name, short_name, game_type, final_port)
        # Start the server's scheduled-backup clock now, so a brand-new install isn't seen as
        # immediately "due" and backed up mid-install (its first scheduled backup is one interval
        # out). Without this, last=0 makes game_backup_due() true the moment installed flips True.
        # Through _record_game_clock: record_game_backup REFUSES (ConfigUnreadable) while config.json
        # is there but unparseable, and a raise here, one line after the row was committed, answered
        # the install with a 500 and left the server "installing" with no job behind it. Started,
        # not a backup: the debug report says none has run yet.
        _record_game_clock(app, gs.id, gs.name, started=True)

        # GMod is the one game that needs mounted content to render maps/props — offer the picked
        # games (validated against the known set). This adds a content step to the install job.
        content_games = _picked_content_games(game_type)
        # Persist it: this list arrives on the form and nowhere else, so without a copy on the row
        # a retry cannot reproduce it even in principle — it re-ran the job with no selection, the
        # content step was skipped, and the server came back without the maps and props that were
        # asked for, silently.
        gs.content_games = ",".join(content_games)
        db.session.commit()
        _prune_jobs(_install_jobs, _install_lock)
        _queue_install_job(gs, content_games)
        _run_install_job(gs.id, remote_id, short_name, game_type, lgsm_name, final_port, content_games,
                         fresh=True)
        _notify_servers_changed(app)   # new "installing" row → appears live on other sessions

        log_action(current_user, "install_server", target=gs.name,
                   detail=f"Type: {game_type}, port: {final_port}", server=gs)
        return _form_ok(_install_started_message(short_name, final_port, desired_port, port_changed,
                                                 name_changed), "manage_servers")

    @app.route("/servers/<int:server_id>/retry-install", methods=["POST"])
    @login_required
    # The SAME pair /servers/install and /servers/add accept. This ran the same install job behind
    # a narrower permission, so someone with MANAGE_SERVERS could install a server but not retry
    # the one that failed — and the dashboard's can_install flag (that pair) rendered the Retry
    # button for them anyway, so the button was there and answered "You do not have permission".
    @permission_required(INSTALL_SERVER, MANAGE_SERVERS)
    @server_access_required
    def retry_install(server_id):
        """Run the install again for a row whose install failed.

        A failed install was a dead end: the row said "Failed", the reason lived in memory until
        the panel restarted, and the only way forward was to delete the server and start over —
        which also throws away the LinuxGSM config the failure usually asks you to change. The
        install job is re-entrant by construction (step 1 keeps an account whose linuxgsm.sh is
        there, and rebuilds one whose isn't only when this process created it — see
        prepare_install_account), so this simply runs it again on the same row.

        Refused for a cause a retry cannot fix. install_retryable is False only for a game
        LinuxGSM caps at an older Ubuntu than the host runs (INSTALL_FAILURE_FINAL), for an
        instance or script name no account may have, and for a first install whose account name
        was taken on the host before step 1 ran (_existing_account_verdict: the panel installs only
        into an account it creates). Spending another half hour arriving at the same line is not a
        service to anyone. Nothing clears the flag but a later install that succeeds: a config
        change fixes none of these causes. A cause the operator CAN fix (a Steam
        account that owns the game, a steamuser) stays retryable — see _InstallRun.fail.
        """
        gs = get_game(server_id)
        # status ALONE, as it used to be `or gs.installed` too. Everything else keys on the
        # status: the dashboard's failed-install card (`srv.status == 'failed'`, which is what
        # renders this very button), the console redirect, /delete. `installed` is a second
        # signal, and it drifted — api.py's install-status poll writes status="failed" without
        # clearing it, so a row reconciled from "configuring" (installed=True since step 4) landed
        # in exactly the state this guard rejected: the card said the install failed and offered
        # Retry, and Retry answered "That server's install didn't fail". The only way out was
        # Remove, which is the dead end the retry flow exists to remove. The job is re-entrant
        # either way, so an already-installed row is not a reason to refuse.
        if gs.status != "failed":
            return _form_err("That server's install didn't fail, so there's nothing to retry.",
                             "manage_servers")
        live = _install_job_running(gs.id)
        if live:
            return _form_err("That install is already running.", "manage_servers")
        if not gs.install_retryable:
            return _form_err(i18n.tr(
                "Trying again won't change this one — {reason} Fix the cause first, or remove the "
                "server.", reason=gs.install_error_sentence()) if gs.install_error else i18n.tr(
                "Trying again won't change this one — see the reason on the row. Fix the cause first, "
                "or remove the server."), "manage_servers")
        remote = gs.remote
        if remote is None:
            return _form_err("That server's host is gone.", "manage_servers")
        _busy = _reboot_refusal(remote)
        if _busy is not None:
            return _busy
        _retry_content = _ms_retry_content(gs)
        # Queued BEFORE the row says "installing", and refused while an uninstall holds the row:
        # an uninstall checks for a live install once and then spends minutes on SSH, and a retry
        # started in that window installed into the account it was about to delete.
        if not _queue_install_job(gs, _retry_content):
            return _form_err("That server is being uninstalled.", "manage_servers")
        gs.status = "installing"
        _r26b_clear_for_retry(gs)
        db.session.commit()
        _run_install_job(gs.id, remote.id, gs.short_name, gs.game_type, gs.lgsm_name, gs.port,
                         _retry_content)
        _notify_servers_changed(app)   # the corner progress widget picks it up from here
        log_action(current_user, "retry_install", target=gs.name, server=gs)
        return _form_ok(i18n.tr("Installing {name} again. Progress is shown in the corner while it runs.",
                                name=gs.short_name), "manage_servers")


def _ms_retry_content(gs):
    """The GMod content selection a retry re-runs the install with.

    The same selection the original install was given, revalidated on the way out so an
    edited row cannot widen it — and the same step count derived from it, rather than a
    hardcoded 8 that made the retry's progress bar wrong for exactly these servers.
    """
    return ([g for g in (gs.content_games or "").split(",")
             if g in GMOD_CONTENT_GAMES] if gs.game_type == "gmod" else [])


def _install_form_refusal(remote, game_type, server_name):
    """The install form's first refusal, if any: the game type, the host's release, then the name.

    -> the form answer to return, or None when all three are acceptable. In that order, so a bad
    game type is refused before the host is asked anything.
    """
    refusal = _game_type_refusal(game_type)
    if refusal is None:
        refusal = _reboot_refusal(remote)
    if refusal is None:
        refusal = _os_cap_refusal(remote, game_type)
    if refusal is None:
        refusal = _server_name_refusal(server_name)
    return refusal


def _reboot_refusal(remote):
    """Refuse an install on a host the panel is rebooting right now. -> answer or None."""
    from panel.services import host_reboot as _hr
    if _hr.reboot_busy(remote.id):
        return _form_err(i18n.tr(_hr.busy_message(remote.display_name)), "manage_servers")
    return None


def _r35b_reboot_refusal(gs):
    """An uninstall's refusal (translated text) while a clean reboot of gs's host is under way, else None."""
    from panel.services import host_reboot as _hr
    if _hr.reboot_busy(gs.remote_id):
        return i18n.tr(_hr.busy_message(gs.remote.display_name))
    return None


def _r35b_reboot_hold(gs):
    """What holds gs against a clean reboot of its host before anything else is asked, else None.

    "install" while it installs; "uninstall" while an uninstall holds it (_claim_uninstall). An
    uninstall stops the server and removes its account over a minute or more: a reboot sent under it
    left the account half removed. The uninstall refuses the other way round (_r35b_reboot_refusal).
    """
    if gs.status in ("installing", "configuring"):
        return "install"
    with _install_lock:
        return "uninstall" if gs.id in _uninstalling else None


def _game_type_refusal(game_type):
    """Refuse a game type that is malformed or not in LinuxGSM's catalogue. -> answer or None."""
    if not GAME_TYPE_RE.match(game_type) or game_type not in {g["shortname"] for g in load_game_list()}:
        return _form_err("Invalid or unknown game type.", "manage_servers")
    return None


def _os_cap_refusal(remote, game_type):
    """Refuse a game LinuxGSM caps below the Ubuntu release this host runs. -> answer or None."""
    # Refuse a game LinuxGSM caps BELOW the release this host runs, now that both facts are
    # known. The alternative is a download that spends minutes arriving at LinuxGSM's own
    # "not supported on Ubuntu 24.04.5" and leaves a failed row to clean up.
    #
    # The cap is LinuxGSM's own refusal in check_deps.sh (lgsm_data._LGC_DISTRO_CAPS), for the host's
    # distro (two games above Ubuntu 20.04 or Debian 11 up to v26.5.0; none since v26.6.0). It is NOT
    # the serverlist's os column, which follows LinuxGSM's Docker image base: at v26.4.0 it left cod,
    # cod2, coduo and mohaa on ubuntu-24.04 while the rest moved to 26.04, and reading it as a cap
    # refused those four on every 26.04 host although LinuxGSM runs them there.
    #
    # Fails OPEN, like game_os_unsupported itself: an unreadable host OS, or a game with no
    # cap, is not evidence of a problem, and refusing an install that would have worked is the
    # worse error. A game with no cap anywhere costs no read of the host.
    if not any(lgsm_data.lgc_distro_cap(game_type, d) for d in ("ubuntu", "debian")):
        return None
    try:
        _host_os = _sm.host_os_slug(remote)
    except Exception:
        _host_os = None
    _game_os = lgsm_data.lgc_distro_cap(game_type, (_host_os or "").split("-")[0])
    if _game_os and _host_os and game_os_unsupported(_game_os, _host_os):
        return _form_err(i18n.tr(
            "LinuxGSM supports {game} only up to {game_os}, and this host runs {host_os} — the install "
            "would download for several minutes and then fail. Install it on a host running "
            "{game_os}, or pick a different game.",
            game=game_type, game_os=_game_os.replace("-", " ").title(),
            host_os=_host_os.replace("-", " ").title()), "manage_servers")
    return None


def _server_name_refusal(server_name):
    """Refuse a typed server name that is not a plain account name. -> answer or None.

    `server_name` arrives lowercased; a blank one means the "{game}server" default.
    """
    if server_name and not INSTANCE_NAME_RE.match(server_name):
        return _form_err("Server name must be lowercase letters, numbers, - or _ and start with "
                         "a letter (it becomes a Linux user on the host).", "manage_servers")
    return None


# Best-effort default port per game for the install form. This is only a pre-install HINT — after
# install the panel reads LinuxGSM's real port(s) via `details` and opens every one, so an imperfect
# default self-corrects. panel/static/js/manage_servers.js PORTS is the same table for the form.
#
# Keyed by LinuxGSM shortname (held to tests/unit/lgsm_shortnames.txt). "insurgency", "gesource",
# "spigot", "paper", "bukkit", "mcbe", "7d2d", "valheim", "projectzomboid", "tshock", "mumble" and
# "openttd" were keys and match no LinuxGSM game; Unturned, Factorio, Avorion, Mordhau and Xonotic
# were keyed by their full names where LinuxGSM's are unt, fctr, av, mh and xnt; and "vs" carried
# Vintage Story's 42420, while LinuxGSM's vs is Vampire Slayer (GoldSrc, port 27015) and Vintage
# Story is "vints".
_R15F_KNOWN_PORTS = {
    # Source engine — default 27015
    "gmod": 27015, "cs": 27015, "css": 27015, "cs2": 27015, "csgo": 27015,
    "tf2": 27015, "hl2dm": 27015, "hldm": 27015, "hldms": 27015, "dods": 27015,
    "ins": 27015, "nmrih": 27015, "l4d": 27015, "l4d2": 27015,
    "zps": 27015, "fof": 27015, "cscz": 27015, "tfc": 27015,
    "ns": 27015, "ricochet": 27015, "dmc": 27015, "sfc": 27015, "bb2": 27015, "vs": 27015,
    "unt": 27015, "bt": 27015,
    # Call of Duty — 28960
    "cod": 28960, "coduo": 28960, "cod2": 28960, "cod4": 28960, "codwaw": 28960,
    # Minecraft family
    "mc": 25565, "pmc": 25565, "mcb": 19132,
    # Survival / sandbox
    "rust": 28015, "sdtd": 26900, "vh": 2456,
    "ark": 7777, "pz": 16261, "terraria": 7777,
    "fctr": 34197, "av": 27000, "eco": 3000, "vints": 42420,
    # Mil-sim / shooters
    "arma3": 2302, "squad": 7787, "mh": 7777, "kf": 7707, "kf2": 7777,
    "q2": 27910, "q3": 27960, "ql": 27960, "wet": 27960, "etl": 27960, "rtcw": 27960,
    "jk2": 27960,
    "xnt": 26000, "ut99": 7777, "ut2k4": 7777,
    # Voice / misc
    "ts3": 9987, "samp": 7777, "mta": 22003,
    # Added by LinuxGSM v24.3.0-v26.4.0 (the `port=` of each one's _default.cfg): Hytale, RuneScape:
    # Dragonwilds, Conan Exiles, Soulmask, HumanitZ, and Jedi Knight: Jedi Academy (OpenJK).
    "hyt": 5520, "rsdw": 7777, "ce": 7777, "sm": 8777, "hz": 7777, "jk3": 29070,
    # Every other game whose _default.cfg sets `port=` to something other than 27015 (LinuxGSM
    # v26.4.0): these were offered 27015. Games that keep their port in the game's own config have
    # no `port=` there and stay on the fallback; `details` corrects them after the install.
    "ck": 1234, "cmw": 7777, "dayz": 2302, "dodr": 7777, "hcu": 7777, "hw": 12871, "inss": 27102,
    "mohaa": 12203, "ohd": 7777, "pvr": 7777, "pw": 8211, "q4": 28004, "qw": 27500,
    "sbots": 7777, "scpsl": 7777, "sf": 7777, "sof2": 20100, "squad44": 10027, "tf": 5001, "ti": 7777,
    "tu": 7777, "ut": 7777, "ut3": 7777, "wf": 44400, "wurm": 3724,
    # Added by LinuxGSM v26.5.0: OpenRA Red Alert and Luanti read `port=` (their startparameters use
    # ${port}). FiveM and Battlefront Eternal keep theirs in their own config (server.cfg,
    # config.json), so these two are the form's hint only and `details` reads the real one. The WON2
    # servers (hlwon, cswon) use 27015, the fallback.
    "orar": 1234, "luanti": 30000, "fivem": 30120, "bfe": 18451,
}


def _desired_install_port(game_type, port):
    """The port the install asks for: the form's, or the game's usual one in place of 27015.

    -> None when it is out of range, which the route refuses.
    """
    if not port or port == "27015":
        port = str(_R15F_KNOWN_PORTS.get(game_type, 27015))
    # _port_or, not int(): a port has a RANGE, and `int(port)` carried none — so 0, -5 and
    # 99999 all reached the row below, the firewall verbs that take it, and the LinuxGSM
    # config written from it. A typo is corrected to the game's default; nothing out of range
    # is stored. (/api/free-port next door has always range-checked its input; this is the
    # endpoint that actually writes a server.)
    return _port_or(port, None)


def _pick_install_port(remote, remote_id, desired_port, game_type):
    """A free port near the one asked for, under _install_alloc_lock. -> (port, changed, refusal).

    `refusal` is the form answer to return (the port is then None), or None.
    """
    # Port-conflict handling: auto-pick the next free port if taken.
    # resolve_free_port SCANS the host's listening ports over SSH, so it raises when the
    # host is simply switched off — and that propagated as a 500. A host being unreachable
    # is a normal condition for this panel, not a fault in it (see _unreachable's docstring,
    # which lists the sibling endpoints this was already true of); it just needs the form
    # shape rather than the JSON one. Caught here, before any row exists.
    #
    # The tailscale and local transports do not raise: a scan that timed out comes back as
    # PortScanUnreadable, and gets the same answer — no port is free that nobody could look at.
    # One more look first, on a fresh read, because a single timed-out `ss` on a busy host is
    # common and refusing an install over it is not the kinder failure.
    try:
        try:
            final_port, port_changed = resolve_free_port(remote, remote_id, desired_port,
                                                         game_type)
        except PortScanUnreadable:
            _sm._invalidate_port_scan(remote_id)
            final_port, port_changed = resolve_free_port(remote, remote_id, desired_port,
                                                         game_type)
    except (ConnectionError, OSError):
        _log.warning("install: host %s unreachable while picking a port", row_label(remote, "name"))
        return None, False, _form_err(i18n.tr(
            "Can't reach {host} right now, so the panel can't check which ports are free. Check the "
            "host is up and try again.", host=remote.name), "manage_servers")
    # None = the allocator found nothing free near the requested port. Refusing names the
    # real problem; storing its old best-guess handed the install a port already in use and
    # let it fail later as the GAME's error.
    if final_port is None:
        return None, False, _form_err(i18n.tr(
            "No free port near {port} on this host — every port in the search range is taken. Pick "
            "a different port.", port=desired_port), "manage_servers")
    return final_port, port_changed, None


def _install_name_taken(remote_id, n):
    """Does a panel row on this host already use the account name `n`?"""
    return GameServer.query.filter_by(short_name=n, remote_id=remote_id).first() is not None


def _next_default_name(remote_id, lgsm_name, n):
    """The first "{lgsm_name}{n}" past `n` that no row on this host uses (n stops at 100).

    -> (name, n), with name None when every one up to 100 is taken: the loop used to stop there
    and hand back the 100th, taken or not, and a second row was made on the same account.
    """
    n += 1
    while _install_name_taken(remote_id, f"{lgsm_name}{n}") and n < 100:
        n += 1
    name = f"{lgsm_name}{n}"
    return (None if _install_name_taken(remote_id, name) else name), n


def _r31b_free_host_name(remote, named, server_name, default):
    """install_game_server's account check on the HOST. -> (short_name, skipped, refusal).

    `named` is (short_name, its host_account_state). The default name skips past an account the
    host already has, the same courtesy as a taken row; a typed name is refused. `default` is
    (remote_id, lgsm_name, n), n being the suffix _dedupe_install_name reached. `skipped` says the
    name moved; refusal is the form answer.
    """
    remote_id, lgsm_name, n = default
    short_name, acct = named
    skipped = False
    while acct == "exists" and not server_name and n < 100:
        short_name, n = _next_default_name(remote_id, lgsm_name, n)
        if short_name is None:
            return None, skipped, _r31b_names_used_up()
        skipped = True
        acct = host_account_state(remote, short_name)
    return short_name, skipped, _host_account_refusal(remote, short_name, acct)


def _r31b_names_used_up():
    """The install form's refusal when every default name is taken (_next_default_name)."""
    return _form_err(i18n.tr("Every default name for this game on this host is taken — type a name for the "
                             "server."), "manage_servers")


def _dedupe_install_name(remote_id, short_name, server_name, lgsm_name):
    """Settle the name against the panel's own rows. -> (short_name, name_changed, n, refusal).

    A TYPED name that is taken is refused (`refusal` is the form answer); the blank-form default is
    given the next free number instead. `n` is the suffix reached, 1 when none was needed.
    """
    if _install_name_taken(remote_id, short_name):
        if server_name:
            return short_name, False, 1, _form_err(i18n.tr(
                "A server named '{name}' already exists on this remote — pick a different name.",
                name=short_name), "manage_servers")
        short_name, n = _next_default_name(remote_id, lgsm_name, 1)
        return short_name, True, n, (None if short_name else _r31b_names_used_up())
    return short_name, False, 1, None


def _host_account_refusal(remote, short_name, _acct):
    """Refuse a name whose account is already on the host, or when the host would not say.

    -> the form answer, or None when the account is absent.
    """
    if _acct is None:
        return _form_err(i18n.tr(
            "Can't reach {host} right now, so the panel can't check whether an account named "
            "'{name}' already exists there. Check the host is up and try again.",
            host=remote.name, name=short_name), "manage_servers")
    if _acct == "exists":
        return _form_err(i18n.tr(
            "An account named '{name}' already exists on this host, and the install would take it "
            "over. Pick a different name — or, if it is a LinuxGSM server, import it from the host's "
            "page.", name=short_name), "manage_servers")
    return None


def _create_install_row(remote_id, server_name, short_name, game_type, final_port):
    """The new server's row, committed in the "installing" state the install job starts from.

    Autostart starts Off, as an import's row does: nothing has written the monitor line yet (the
    account is new: step 1 installs into no account it did not create). From here the column moves
    only on what a cron write or a crontab read reports (_record_autostart), so a run where every
    one of them fails leaves what is known — Off for a new server, an earlier attempt's answer for
    a retry — rather than the model's default On, or an Off a failed write never learned.
    """
    gs = GameServer(
        remote_id=remote_id, name=server_name or short_name, short_name=short_name,
        game_type=game_type, game_display=game_type, port=final_port,
        installed=False, status="installing", autostart=False,
    )
    db.session.add(gs)
    db.session.commit()
    return gs


def _picked_content_games(game_type):
    """The GMod content the install form picked, checked against the known set; [] for other games."""
    return ([g for g in request.form.getlist("content_games") if g in GMOD_CONTENT_GAMES]
            if game_type == "gmod" else [])


def _queue_install_job(gs, content_games):
    """Put the install job on the board, queued, for the progress widget to find.

    The entry also carries the row's identity ("born", its created_at): the job looks its row up
    by id again from the worker thread, and after a delete that id can belong to another row.

    False, and nothing queued, while an uninstall of this row holds it (see _claim_uninstall):
    asked under the same lock the uninstall's claim takes, so the check and the queueing are one
    step and a retry cannot slip in between an uninstall's checks and its `userdel`.
    """
    with _install_lock:
        if gs.id in _uninstalling:
            return False
        _install_jobs[gs.id] = {
            "status": "running", "step": 0, "total": (9 if content_games else 8),
            "step_name": "Queued",
            "message": "", "log": [], "started": time.time(), "updated": time.time(),
            "name": gs.name, "born": row_birth(gs),
        }
    return True


def _install_job_running(server_id):
    """Is an install job for this server running right now?"""
    with _install_lock:
        return (server_id in _install_jobs
                and _install_jobs[server_id].get("status") == "running")


def _install_started_message(short_name, final_port, desired_port, port_changed, name_changed):
    """What the install route answers once the job is queued.

    One whole sentence per case: the two parenthesised notes were spliced into the middle of it,
    so no catalog key matched any of the four.
    """
    # "Progress is shown live below" was not true here. This route is submitted from the
    # Install a Server page, whose only progress row is on a DIFFERENT page — so the install
    # produced a toast pointing at nothing, and the dashboard then showed the server as
    # "installing" with no progress of any kind. The corner widget (install_progress.js) is
    # what makes the sentence true now, on whatever page you happen to be on.
    sentence = _R15E_INSTALL_STARTED[(bool(port_changed), bool(name_changed))]
    return i18n.tr(sentence, name=short_name, port=final_port, wanted=desired_port)


_R15E_INSTALL_STARTED = {
    (False, False): "Installing {name} on port {port}. Progress is shown in the corner while it runs.",
    (True, False): ("Installing {name} on port {port} (port {wanted} was busy — using {port}). Progress "
                    "is shown in the corner while it runs."),
    (False, True): ("Installing {name} on port {port} (the default name was taken — using '{name}'). "
                    "Progress is shown in the corner while it runs."),
    (True, True): ("Installing {name} on port {port} (port {wanted} was busy — using {port}) (the "
                   "default name was taken — using '{name}'). Progress is shown in the corner while "
                   "it runs."),
}


def _install_job_runner(app):
    """Build the install job for `app`: _run_install_job(...) starts one run on a worker thread."""

    def _run_install_job(gs_id, remote_id, short_name, game_type, lgsm_name, final_port, content_games=None,
                         fresh=False):
        """Full game-server install as a tracked background job with step progress.

        Steps (8, or 9 for GMod-with-content): user → LinuxGSM → deps → game files → config →
        port/firewall → autostart → [GMod content] → start. Progress → _install_jobs[gs_id].
        """
        content_games = content_games or []
        _app = app
        # Taken NOW, on the request's thread: the entry _queue_install_job just registered, and
        # with it the row's identity. Everything this run reports goes into THAT entry and onto
        # THAT row, never into whatever holds the id by the time a step finishes.
        with _install_lock:
            run = _InstallRun(app, gs_id, _install_jobs.get(gs_id))
        _fail = run.fail
        # Everything the step helpers below need to know about this run, and how it reports.
        job = SimpleNamespace(app=app, gs_id=gs_id, remote_id=remote_id, short_name=short_name,
                              game_type=game_type, lgsm_name=lgsm_name, final_port=final_port,
                              content_games=content_games, p=run.progress, fail=_fail,
                              finish=run.finish, run=run)

        def _run():
            try:
                with _app.app_context():
                    remote = db.session.get(RemoteServer, remote_id)
                    gs = run.first_load()
                    if not remote or not gs:
                        return
                    # Hard stop before any destructive root command below: an empty short_name
                    # would turn `rm -rf /home/{short_name}` into `rm -rf /home/` (every home dir).
                    # It's always set upstream (server_name or lgsm_name), but never trust that here.
                    if not short_name:
                        _fail("Preparing user account", i18n.Sentence("internal error: missing instance name"))
                        return
                    # The same test every command builder applies, BEFORE step 1 creates an
                    # account. A retry takes both names from the stored row, which @validates
                    # never re-checks on a load (a restored backup, a hand-edited panel.db); the
                    # builders below would each refuse, but only after the account step had run
                    # through the privileged verbs with a name nothing else accepts.
                    if not _sm.game_idents_ok(short_name, lgsm_name):
                        _fail("Preparing user account",
                              i18n.Sentence("the instance or script name is not a plain account name"),
                              retryable=False)
                        return

                    # 1. User account. prepare_install_account decides, and it deletes nothing it
                    #    did not create: the old inline version ran userdel -r and an rm -rf of the
                    #    home against ANY existing account without a linuxgsm.sh — every ordinary
                    #    login on the host — ignored both return codes and the useradd's, and went
                    #    on to install as whatever account was left.
                    run.progress(1, "Preparing user account")
                    _acct_ok, _acct_why, _acct_retry = prepare_install_account(
                        remote, remote_id, short_name, fresh)
                    if not _acct_ok:
                        _fail("Preparing user account", _acct_why, retryable=_acct_retry)
                        return
                    _r28b_drop_left_account(gs, remote_id, short_name)

                    # Dependencies BEFORE LinuxGSM: fetching it needs wget and LinuxGSM itself
                    # runs curl, and on a minimal host (Ubuntu's minimal and cloud images have
                    # neither) it was the dependency step that installed them — one step too late.
                    # The step reads the panel's own copy of LinuxGSM's package lists, never the
                    # script it is about to download, so nothing it needs comes from that step.
                    _install_dependencies(job, remote)
                    if not _install_linuxgsm(job, remote):
                        return
                    if not _install_game_files(job, remote, gs):
                        return
                    # Files have landed — the server IS installed, but it still needs configuring
                    # and starting (steps 5-8). Use a distinct "configuring" status (NOT "installing")
                    # so the state model is honest: the status poller skips it just like "installing"
                    # (it isn't fully up yet), and if the panel restarts before step 8 the reconciler
                    # heals it instead of it sitting stuck.
                    gs.installed = True; gs.status = "configuring"; db.session.commit()
                    _configure_and_start(job, remote, gs)
            except (_InstallAbandoned, RowReplaced):
                # The server was deleted mid-install (its host with it, perhaps). Nothing is
                # recorded: the entry and the row that would take it may be another server's now.
                _log.info("install job for server #%s stopped: the server was deleted", gs_id)
            except Exception as e:
                # Go through _fail so an unexpected crash leaves the same recoverable state as
                # every other failure: a reason on the row, status "failed", and the dashboard
                # told. Setting only the in-memory job left the row saying "installing" for ever
                # — no reason, no Retry, and /delete refusing to remove it.
                _job_crashed(job, e)

        threading.Thread(target=_run, daemon=True).start()

    return _run_install_job


class _InstallAbandoned(Exception):
    """The row an install job was started for is gone, or another row holds its id now."""


class _InstallRun:
    """One install job's identity: the progress entry it registered and the row it was for.

    SQLite hands a deleted server's id to the next server created. Deleting a host deletes its
    servers with it, whatever they are doing — so a delegated admin's install, still running,
    wrote its progress into the NEXT install's entry (flipping it to "failed" or "done"), and its
    failure or success onto the next server's row. Each step now reports into the entry it
    registered, checks the row it was started for is still there (and stops the install when it
    is not, rather than running more root steps for a server the panel no longer has), and
    writes a result only onto that row. The ORM objects the steps hold are covered by the
    models' identity guard (models.RowReplaced).
    """

    def __init__(self, app, gs_id, entry):
        self.app, self.gs_id, self.entry = app, gs_id, entry
        self.born = entry.get("born", _NO_BIRTH) if entry is not None else _NO_BIRTH

    def job(self):
        """Our entry in _install_jobs, or None once it is not the one registered. Hold the lock."""
        j = _install_jobs.get(self.gs_id)
        return j if self.entry is None or j is self.entry else None

    def first_load(self):
        """The worker's first load: the row, or None when it is not the one the job was for.

        A job queued without an entry (the retry closure driven directly) takes its identity
        from this load.
        """
        gs = claim_row(GameServer, self.gs_id, self.born)
        if gs is not None and self.born is _NO_BIRTH:
            self.born = row_birth(gs)
        return gs

    def row(self):
        """The row this install is for, or None when it is gone or another row took its id."""
        return same_row(GameServer, self.gs_id, self.born)

    def _set(self, step, name, status="running", message=""):
        with _install_lock:
            j = self.job()
            if j is None:
                return
            j["step"], j["step_name"], j["status"], j["updated"] = step, name, status, time.time()
            if message:
                # A record, not the page: install-status translates it for the viewer who asks.
                j["message"] = message  # i18n-ignore
            j["log"].append(f"[{step}/{j['total']}] {name}")

    def progress(self, step, name, status="running", message=""):
        """Move this job to `step` in its live record, and log the step.

        Raises _InstallAbandoned when the row is gone: every step reports here before it runs.
        """
        if self.row() is None:
            raise _InstallAbandoned("server #%s is no longer the one this install was for"
                                    % self.gs_id)
        self._set(step, name, status, message)

    def fail(self, name, detail="", retryable=True, explained=False):
        """Record a failed install — in the live job AND on the row.

        The job dict is in memory, so until now the reason existed only until the panel
        restarted or the operator navigated away, and the Game Servers row said "Failed" and
        nothing else. That is the state the user is left in: no reason, no retry, nothing to
        act on. Persisting it is what lets the row say why and offer the right next step.

        `retryable` is False only for a cause nothing about trying again changes — today
        that is a game LinuxGSM caps at an older Ubuntu than the host runs, an instance or
        script name no account may have, and a first install whose account name was taken on
        the host before step 1 (see retry_install). The row then offers Remove instead of Retry. A cause the operator can act on (free a dump slot,
        add a Steam account, let the Windows-prime workaround run) stays retryable: its
        message tells them what to do, and Retry is how they do it. See
        INSTALL_FAILURE_FINAL.

        `explained` means `name` IS the whole explanation, so the raw tail is not appended to
        it on the row. It matters because the tail is the tool's own last word, and the tool
        is sometimes wrong: LinuxGSM ends an "Invalid platform" failure with "Check
        steamcmdforcewindows setting and system architecture", which points at the host, and
        the host is not the problem (the app publishes no Linux launch configuration — proven
        on the test box). Appending that after the correct sentence undoes it. The tail still
        goes to the live job, which is where the unabridged output belongs.
        """
        # Strip the ANSI before it goes anywhere. LinuxGSM and SteamCMD colour their output,
        # and the last 300 bytes of a failed install is nearly all escape sequences — which is
        # what the operator was shown, verbatim:
        #
        #   info...\x1b[0mOK \x1b[0mERROR! Failed to install app '222860' (Invalid platform)
        #   \x1b[0mUnloading Steam API...\x1b[0mOK \x1b[0m\x1b[31mFailure!\x1b[0m Installing…
        #
        # The panel has had strip_escapes since the console was written; this path just never
        # called it. Collapse the whitespace too: the raw tail arrives full of \r and column
        # padding that turns one sentence into five ragged lines in a corner card.
        # A Sentence keeps its template, so the viewer is shown it whole (install-status translates it);
        # only the host's raw text is cleaned — and a Sentence carrying host output (useradd's or
        # userdel's stderr, the dependency step's tail) is given it through readable_reason where
        # it is built, since this skips it.
        if not isinstance(detail, i18n.Sentence):
            detail = readable_reason(detail)
        with _install_lock:
            j = self.job()
            cur = j["step"] if j else 0
        self._set(cur, name, status="failed", message=detail)
        try:
            _row = self.row()
            if _row is not None:
                record_install_failure(_row, name, detail, retryable, explained)
                db.session.commit()
        except Exception:
            _log.debug("could not record the install failure on the row", exc_info=True)
        # Tell every open dashboard immediately, rather than leaving the explanation to appear
        # whenever someone happens to reload.
        _notify_servers_changed(self.app)

    def finish(self, msg, warn=False):
        """Mark this job done with `msg`; `warn` is done, but with a caveat."""
        # A install that got here worked, whatever happened on an earlier attempt — clear the
        # recorded reason, or a retried server keeps showing the failure it recovered from.
        try:
            _row = self.row()
            if _row is not None and (_row.install_error or _row.install_error_i18n or not _row.install_retryable):
                _row.install_error, _row.install_error_i18n, _row.install_retryable = "", None, True
                db.session.commit()
        except Exception:
            _log.debug("could not clear the install failure on the row", exc_info=True)
        _notify_servers_changed(self.app)   # a finished install clears a banner as surely as one appears
        with _install_lock:
            j = self.job()
            if j is not None:
                j["status"], j["step"] = "done", j["total"]
                j["step_name"], j["message"], j["updated"] = "Complete", msg, time.time()
                j["warn"] = bool(warn)   # done, but with a caveat (e.g. installed yet didn't start)


def _job_crashed(job, e):
    """Record an install job that raised: called from _run's `except`, with `e` what it raised.

    By then the app context _run opened has already been exited, so this pushes one of its own.
    """
    app = _app = job.app
    _fail = job.fail
    app.logger.exception("install job failed")
    try:
        # ...and PUSH the context to do it in. `with _app.app_context():` sits INSIDE
        # this try, so Python has already run its __exit__ by the time an exception
        # reaches here — there is no application context left. _fail's
        # `_db.session.get(...)` is scoped by flask-sqlalchemy's _app_ctx_id(), which
        # raises "Working outside of application context" with none pushed, and
        # _fail's own `except Exception` swallowed that at debug level. So the
        # paragraph above described the intent and not the behaviour: the in-memory
        # job (a plain dict, no context needed) showed "failed" in the corner widget
        # while the ROW stayed status="installing", install_error="" — no reason, no
        # Retry, /delete refusing it, and the reconciler answering None for ever
        # because step 1 never got as far as creating the account. Every
        # ConnectionError paramiko raises out of run_command landed here.
        with _app.app_context():
            _fail("Install failed unexpectedly", str(e))
    except Exception:
        _log.debug("could not record the unexpected install failure", exc_info=True)
        with _install_lock:
            j = job.run.job()
            if j is not None:
                j["status"], j["message"], j["updated"] = "failed", str(e), time.time()


def _install_linuxgsm(job, remote):
    """Step 3 of the install job: fetch LinuxGSM and create the instance. -> False once it failed."""
    short_name, game_type, lgsm_name = job.short_name, job.game_type, job.lgsm_name
    _p, _fail = job.p, job.fail
    # 3. Download & set up LinuxGSM (canonical script name), with wget and curl now on the host.
    _p(3, "Downloading LinuxGSM")
    # C.UTF-8 and no LANGUAGE for the sudo that switches account (_R19A_C_LOCALE, as a privileged
    # verb runs): the retry below recognises sudo's "unknown user" by its words, which a German
    # host's language pack translates, so the retry never fired there. sudo keeps LC_ALL and LANG,
    # so linuxgsm.sh runs in C.UTF-8 too: the locale the helper's _game_env already gives LinuxGSM.
    # (A LANGUAGE in /etc/default/locale can come back through sudo's PAM stack; nothing in this
    # step reads a gettext-translated word from the child, only LinuxGSM's own English.)
    install_cmd = _sm._R19A_C_LOCALE + _sm.game_user_cmd(
        short_name, f"cd /home/{short_name} && "
                    f"wget -q -O linuxgsm.sh https://linuxgsm.sh && chmod +x linuxgsm.sh && "
                    f"bash linuxgsm.sh {lgsm_name}", selfname=lgsm_name) + " 2>&1"
    out = err = ""; rc = -1
    for attempt in range(10):
        out, err, rc = _sm.run_command(remote, install_cmd, timeout=300, sudo=False)
        if not _account_not_resolvable_yet(out + err, short_name):
            break
        time.sleep(0.5 * (attempt + 1))
    if "Unknown game server" in out:
        _fail("Invalid game type", i18n.Sentence("'{game}' is not a valid LinuxGSM shortname.", game=game_type)); return False
    if rc != 0:
        _fail("LinuxGSM setup failed", (out or err)[-300:]); return False
    return True


def _install_dependencies(job, remote):
    """Step 2 of the install job: the game's system packages, as root. Not fatal, never silent."""
    short_name, game_type, _p = job.short_name, job.game_type, job.p
    # 2. System dependencies (as root — the game user has no sudo).
    _p(2, "Installing dependencies")
    try:
        deps_ok, deps_msg = install_game_dependencies(remote, game_type)
    except Exception:
        deps_ok, deps_msg = False, "the dependency step raised"
        _log.debug("_run: install_game_dependencies raised", exc_info=True)
    if not deps_ok:
        # Deliberately NOT fatal: LinuxGSM re-reports what is missing at step 4 and
        # this runs again with those exact names, and plenty of games install fine
        # without the optional ones. But it has to be VISIBLE. This was a bare
        # `except` logging at debug level, and the function returned success
        # regardless (its pipeline ended in `echo deps-done`) — so on a host where
        # the whole step was REFUSED by sudo, nothing was written anywhere and the
        # install carried on to fail later looking like a bad download.
        # i18n-ignore: an install job's record, written on a worker thread with no viewer and shown
        # by the corner card under data-no-i18n (it ends with the tool's own output), as every
        # other line of the job's log is.
        # The job's record (install-status translates it for the viewer who asks).
        _p(2, "Installing dependencies", message=i18n.Sentence(  # i18n-ignore
            "Some dependencies did not install — continuing; step 4 reports anything still missing. {output}",
            output=readable_reason(deps_msg)[-200:]))
        _log.warning("install %s: dependency step failed: %s",
                     short_name, (deps_msg or "")[:300])


def _install_game_files(job, remote, gs):
    """Step 4 of the install job: download the game files, and check they landed. -> False once failed.

    Up to three downloads, each judged by what is on disk rather than by the exit code, with the
    Invalid-platform workaround run at most once and a failed checksum downloaded again once.
    """
    app, short_name, lgsm_name, _fail = job.app, job.short_name, job.lgsm_name, job.fail
    # 4. Download the game server files (the long step). A truncated / corrupt archive
    #    can leave LinuxGSM "done" — even with exit code 0 — but with NO game files
    #    (exactly how a bad cod2 download failed silently). So DON'T trust the exit
    #    code: after each attempt verify the files actually landed (_looks_installed),
    #    and on failure wipe LinuxGSM's cached download and retry from scratch.
    auto = _game_files_command(job, remote)
    installed_ok = False
    last_out = ""
    why = None
    primed_windows = False
    sum_retried = False     # a failed checksum is downloaded once more, once
    attempt, passes = 0, 3
    while attempt < passes:
        last_out = _download_game_files(job, remote, auto, attempt, last_out)
        # The real test — did the game files actually install? rc alone lies on a
        # corrupt/truncated download.
        #
        # THREE answers. `is True` was right about the true branch and wrong about
        # everything else: it sent None ("couldn't tell") down the same path as
        # False ("clearly not there"), and that path is destructive. It wipes
        # /home/<n>/lgsm/tmp and re-runs the 30-minute auto-install twice more,
        # then writes installed=False / status="failed" with "the download may be
        # corrupt or the mirror unreachable" — a diagnosis of a download it never
        # managed to look at. _looks_installed answers None exactly when the read
        # failed, which on a tailscale host is the ordinary outcome of reading a
        # box that has just written 20 GB (the `details` and `du` both time out,
        # and the transport returns ("", "…timed out", -1) without raising). A
        # fully installed Rust server therefore got ~90 minutes of re-downloading
        # and then a failure. 7d1d64f gave the helper its third state and taught
        # app.py and api.py to branch on it; this caller was missed.
        verdict = _looks_installed(app, remote, short_name, lgsm_name)
        if verdict is True:
            _note_lgsm_exit(short_name, last_out)
            installed_ok = True
            break
        if verdict is None:
            # Could not read the host. Touch nothing, blame nothing, and say so —
            # retryable, because a retry is exactly what this needs.
            _fail("Couldn't check whether the game files installed — the panel "
                  "could not read the host. The files may well be there; try "
                  "again once the host is answering.",
                  last_out[-300:], retryable=True, explained=True); return False
        remedies = (primed_windows, sum_retried)
        again, why, last_out, primed_windows, sum_retried = _game_files_next(
            job, remote, gs, auto, last_out, primed_windows, sum_retried)
        if not again:
            break
        attempt += 1
        # A one-off remedy chosen on the last pass (the Windows-depot prime, a second download after
        # a failed checksum) gets the pass it promised: the loop used to end there, so a prime that
        # worked was recorded as a failed install and a classified checksum failure lost its words.
        if attempt == passes and (primed_windows, sum_retried) != remedies:
            passes += 1
    if not installed_ok:
        _wipe_lgsm_tmp(remote, short_name)    # the last try's partial archive, GBs, not left behind
        _fail_game_files(job, why, last_out)
        return False
    return True


def _game_files_next(job, remote, gs, auto, last_out, primed_windows, sum_retried):
    """Step 4 after a download whose files are not there.

    -> (download again?, the cause or None, last_out, primed_windows, sum_retried): the two flags are
    the one-off remedies already used in this install (the Invalid-platform prime, a second download
    after a failed checksum).
    """
    # Some failures a second download cannot fix: no Steam licence, no crash-dump
    # slot, a game LinuxGSM does not support on this release. Retrying those
    # costs up to an hour and ends with the same wrong "may be corrupt" advice.
    why = classify_install_failure(last_out)
    # ...except "Invalid platform", which CAN be fixed — it is a SteamCMD bug,
    # and LinuxGSM's maintainer found the way through it in
    # GameServerManagers/LinuxGSM#4754: set steamcmdforcewindows, install (which
    # pulls the Windows depot and gets SteamCMD past its own refusal), unset it,
    # then validate, which pulls the Linux binaries. LinuxGSM v26.3.0 (#4979)
    # does this itself ("Invalid platform - applying SteamCMD Windows platform
    # workaround"), so on that release the files have landed before this is
    # reached; this stays for accounts on an older release.
    #
    # The panel does that ITSELF. The alternative is telling an operator to go
    # and read a GitHub thread, which is the opposite of what this is for.
    # Once per install: if priming does not take, the next pass reports it
    # rather than looping.
    if why and why[0] == "steam_platform" and not primed_windows:
        primed_windows = True
        # Judged on what the next pass finds.
        return True, None, _prime_windows_depot(job, remote, gs, auto, last_out), primed_windows, sum_retried
    # A download that failed LinuxGSM's checksum is downloaded once more: a transfer corrupted or
    # cut off on the way gets a good copy. The command clears lgsm/tmp first, since LinuxGSM
    # re-checks a file it already has instead of fetching it again (core_dl.sh fn_fetch_file).
    # The same failure a second time is reported with LinuxGSM's own numbers.
    if why and why[0] == "download_checksum" and not sum_retried:
        return True, None, last_out, primed_windows, True
    if why:
        return False, why, last_out, primed_windows, sum_retried
    # Not really installed: download again. The next download starts with LinuxGSM's cached
    # (likely partial or corrupt) archive cleared (_LGSM_TMP_CLEAR in the command itself).
    return True, None, last_out, primed_windows, sum_retried


def _note_lgsm_exit(short_name, last_out):
    """Log a LinuxGSM "Install Failed!" whose game files are in place anyway.

    LinuxGSM ends with exit code 1 when a FAIL was the last thing it logged, and some of its FAILs do
    not stop the install (install_config.sh copying a config file, setting the hostname): the panel
    writes those settings itself in the next steps, so the files decide, and the log keeps the rest.
    """
    if lgsm_exit_status(last_out) == 1:
        _log.warning("install %s: LinuxGSM ended with exit code 1 (%s) but the game files are in place",
                     short_name, lgsm_fail_lines(last_out)[:300] or "no FAIL line")


def _game_files_command(job, remote):
    """Step 4's auto-install command, once any stale Steam crash-dump slot is freed. -> the command."""
    short_name, lgsm_name = job.short_name, job.lgsm_name
    # Every download starts with LinuxGSM's own lgsm/tmp emptied (_LGSM_TMP_CLEAR). A download cut off
    # part way leaves its partial file there under the archive's own name, and LinuxGSM's fn_fetch_file
    # downloads only a file that is MISSING: every later run, a Retry included, re-checked that partial
    # and failed its checksum (seen with 3.6 and 6.1 GB archives from linuxgsm.download). In the same
    # command, so it costs no extra round trip. The exit status is printed after LinuxGSM ends, as the
    # game account, so it reaches the panel whichever transport runs it (lgsm_exit_status reads it).
    auto = _sm.game_user_cmd(short_name, f"cd /home/{short_name} && {_LGSM_TMP_CLEAR} && ./{lgsm_name} "
                                         f"auto-install; echo \"{LGSM_EXIT_MARK}$?\"", selfname=lgsm_name) + " 2>&1"
    # Free any Steam crash-dump slot left behind by a deleted game account. Steam
    # has ten, one per account, and a full table stops SteamCMD dead on a host
    # whose servers were all working — see do_steam_dumps_sweep. Best-effort: a
    # host that has never run out has nothing to free.
    try:
        _sm.run_privileged(remote, "steam-dumps-sweep", [short_name], timeout=20)
    except Exception:
        _log.debug("_run: steam dumps sweep failed", exc_info=True)
    return auto


def _download_game_files(job, remote, auto, attempt, last_out):
    """One download attempt of step 4, run again with any packages LinuxGSM names. -> last_out."""
    _p = job.p
    # Whole sentences: install-status translates the step name for whoever asks.
    _p(4, "Downloading game server files (this can take a while)" if attempt == 0 else
          i18n.Sentence("Downloading game server files (this can take a while) — retry {n}", n=attempt))
    out, err, _ = _sm.run_command(remote, auto, timeout=1800, sudo=False)
    last_out = out or err or last_out
    missing = parse_missing_deps((out or "") + "\n" + (err or ""))
    if missing:
        last_out = _retry_with_missing_deps(job, remote, auto, missing, last_out)
    return last_out


def _retry_with_missing_deps(job, remote, auto, missing, last_out):
    """Install the packages LinuxGSM said were missing, then download again. -> last_out."""
    short_name, game_type = job.short_name, job.game_type
    try:
        # The account and its script, so a name the panel's own copy of LinuxGSM's list refuses is
        # looked up at the release this account runs, which is the list its check_deps read.
        _r_ok, _r_msg = install_game_dependencies(
            remote, game_type, extra=" ".join(missing), account=short_name, selfname=job.lgsm_name)
        if not _r_ok:
            _log.warning("install %s: retry of the dependency step failed: "
                         "%s", short_name, (_r_msg or "")[:300])
        out, err, _ = _sm.run_command(remote, auto, timeout=1800, sudo=False)
        last_out = out or err or last_out
    except Exception:
        _log.debug("_run: ignored non-fatal error", exc_info=True)
    return last_out


def _prime_windows_depot(job, remote, gs, auto, last_out):
    """The Invalid-platform workaround: prime with the Windows depot, unset it, validate. -> last_out.

    _install_game_files says why; the flag's reset is in a `finally`, so it cannot be left set.
    """
    short_name, lgsm_name, _p = job.short_name, job.lgsm_name, job.p
    try:
        _p(4, "Working around a SteamCMD bug (priming with the Windows "
              "depot — this downloads twice, so it takes a while)")
        lgsm_write_config(remote, short_name, lgsm_name,
                          {"steamcmdforcewindows": "yes"})
        # try/finally, because leaving this key set is WORSE than the
        # failure that would leave it. It is written to the instance
        # config, which outlives the install: with it still "yes" every
        # later update and validate for this server fetches the WINDOWS
        # depot, so a server that installed fine breaks the first time it
        # is updated, months later, for a reason nothing on screen
        # connects to this install. The download raising — an SSH drop, a
        # timeout — used to skip the reset entirely.
        try:
            out, err, _ = _sm.run_command(remote, auto, timeout=2700,
                                          sudo=False)
            last_out = out or err or last_out
        finally:
            # "no", not a delete: LinuxGSM tests `== "yes"`, and
            # lgsm_write_config replaces a key in place rather than
            # removing one, so this is the same thing through the safe
            # writer. It RETURNS (ok, message) and does not raise, so a
            # failed reset is only visible if the result is read — try
            # once more, then say plainly what is left behind.
            _unset_ok = False
            for _try in range(2):
                _unset_ok = bool(lgsm_write_config(
                    remote, short_name, lgsm_name,
                    {"steamcmdforcewindows": "no"})[0])
                if _unset_ok:
                    break
            if not _unset_ok:
                _log.warning(
                    "install %s: could not clear steamcmdforcewindows on "
                    "%s — it is still 'yes', so this server's future "
                    "updates will fetch the Windows depot until it is "
                    "changed in Files & Config",
                    short_name, lgsm_name)
        _p(4, "Fetching the Linux server binaries")
        _sm.run_as_game_user(remote, short_name, "validate",
                             timeout=2700, selfname=gs.lgsm_name)
    except Exception:
        _log.warning("install %s: the Invalid-platform workaround failed",
                     short_name, exc_info=True)
    return last_out


# LinuxGSM's download folder (tmpdir="${lgsmdir}/tmp", linuxgsm.sh) emptied, relative to the game
# account's home and run as that account: only when lgsm and lgsm/tmp are real folders, never through a
# link, so nothing outside lgsm/tmp is touched. It names no account, so one text serves every install.
_LGSM_TMP_CLEAR = ("{ [ -d lgsm ] && [ ! -L lgsm ] && [ -d lgsm/tmp ] && [ ! -L lgsm/tmp ] "
                   "&& rm -rf -- lgsm/tmp/* lgsm/tmp/.[!.]* 2>/dev/null; true; }")


def _wipe_lgsm_tmp(remote, short_name):
    """Empty LinuxGSM's download folder after a failed step 4: a partial archive there is GBs. Best-effort."""
    try:
        _sm.shell_as_game_user(remote, short_name, f"cd /home/{short_name} && {_LGSM_TMP_CLEAR} && echo cleared",
                               timeout=30)
    except Exception:
        _log.debug("_run: ignored non-fatal error", exc_info=True)


def _lgsm_said(why, last_out):
    """The FAIL lines LinuxGSM ended with, when it exited non-zero for a cause nothing classified ("" else)."""
    if why or lgsm_exit_status(last_out) in (None, 0):
        return ""
    return lgsm_fail_lines(last_out)


def _fail_game_files(job, why, last_out):
    """Record step 4 as failed: the classified cause, else LinuxGSM's own FAIL lines, else the generic reason."""
    _fail = job.fail
    # (_fail writes installed/status/reason together — see above.)
    # Being classified is not the same as being hopeless. Three of the four
    # causes are "do this, then try again" and their messages say exactly
    # that, so taking Retry away contradicts the sentence above the button.
    # Only INSTALL_FAILURE_FINAL is beyond a retry.
    # LinuxGSM said why: a non-zero exit with its FAIL lines (a download that did not complete, a
    # game it has no files for). That is the reason shown, not a guess about the mirror.
    said = _lgsm_said(why, last_out)
    if said:
        _fail("Game files didn't install — LinuxGSM stopped with this failure", said, retryable=True)
        return
    _fail(why[1] if why else
          ("Game files didn't install after 3 tries — the download may be corrupt "
           "or the mirror unreachable. Try again shortly."),
          last_out[-300:],
          retryable=not (why and why[0] in INSTALL_FAILURE_FINAL),
          explained=bool(why))


def _configure_and_start(job, remote, gs):
    """Steps 5 to the end of the install job, once the game files have landed."""
    cron_written = _configure_server(job, remote, gs)
    port_conflict, port_unchecked = _open_game_ports(job, remote, gs)
    _seed_scpsl_port_config(remote, job.short_name, gs)
    _enable_autostart(job, remote, gs, cron_written)
    start_step = _install_gmod_content(job, remote)
    started = _start_and_verify(job, remote, gs, start_step)
    if not getattr(job, "port_read", True):
        started = _read_port_after_start(job, remote, gs, started)
    # None, not an empty set, when step 6 never reached its decision: an empty set read as "step 6
    # withheld nothing", and the re-read then opened every port `details` reported — SSH included.
    _reopen_runtime_ports(remote, job.short_name, gs, port_conflict, port_unchecked,
                          getattr(job, "withheld", None))
    _report_install_outcome(_lgc_noting(_r13b_noting_content_note(_noting_firewall_failure(job))), gs,
                            (port_conflict, port_unchecked), started)


# Appended to whatever the install's last word is when step 6 raised (see _open_game_ports). The
# host's Firewall page takes Manage Remotes and an install only Manage Servers, so the sentence
# says who else can — as edit_server's does for the same button.
FIREWALL_STEP_FAILED = i18n.Sentence(
    "The firewall step failed, so this server's ports may not be open: open them from the host's "
    "Network tab ('Open all ports'), or ask someone who manages the host to.")


def _noting_firewall_failure(job):
    """`job`, with a finish that also says the firewall step failed — when it did.

    Step 6 swallows its exception (a firewall problem must not fail an install whose files are
    there), and the install then ended "installed and started" over ports it never opened. The
    operator is told instead, whichever sentence the outcome picked, and the job is a warning.
    """
    if not getattr(job, "firewall_failed", False):
        return job

    def finish(msg, warn=False):
        job.finish(i18n.Sentences(msg, FIREWALL_STEP_FAILED), warn=True)
    return SimpleNamespace(**dict(vars(job), finish=finish))


def _r13b_noting_content_note(job):
    """`job`, with a finish that also says what step 8's GMod content did not do — when it did not.

    The step is best-effort, so a skipped or failed one never fails the install; but it only
    logged, and the install finished "installed and started" with nothing downloaded or mounted
    (the maps then show ERROR textures). Said the way _noting_firewall_failure says a failed
    firewall step: appended to the last word, the job a warning, and named in the audit entry.
    """
    note = getattr(job, "content_note", None)
    if not note:
        return job

    def finish(msg, warn=False):
        job.finish(i18n.Sentences(msg, note), warn=True)
    return SimpleNamespace(**dict(vars(job), finish=finish))


# Step 5's word on Project Zomboid's admin password (_lgc_seed_pz_admin), appended to the install's.
LGC_PZ_ADMIN_SET = i18n.Sentence(
    "Project Zomboid's admin password was set to a random one: it is adminpassword in Files & Config "
    "(LinuxGSM's own default is CHANGE_ME).")
LGC_PZ_ADMIN_NOT_SET = i18n.Sentence(
    "The panel could not set Project Zomboid's admin password, so it is still LinuxGSM's default, "
    "CHANGE_ME: set adminpassword in Files & Config before anyone joins.")
# ...when the password is already not CHANGE_ME (an install retried after step 5 set one, or the
# operator's own): nothing was changed, and nothing is wrong.
LGC_PZ_ADMIN_KEPT = i18n.Sentence(
    "Project Zomboid's admin password is no longer LinuxGSM's default, so the panel left it as it is "
    "(adminpassword in Files & Config).")
# ...and when the config could not be read: what the password is, is not known.
LGC_PZ_ADMIN_UNREAD = i18n.Sentence(
    "The panel could not read Project Zomboid's config, so whether its admin password is still "
    "LinuxGSM's default, CHANGE_ME, is not known: check adminpassword in Files & Config before anyone "
    "joins.")


def _lgc_seed_pz_admin(job, remote, gs):
    """Step 5 for Project Zomboid: a random adminpassword before the first start.

    LinuxGSM v26.3.0 (#4991) starts pzserver with `-adminpassword ${adminpassword}` and ships
    CHANGE_ME, and Project Zomboid creates its admin account from it on that first start. The
    password is written to the instance cfg and never logged; the install's last word says where
    it is (job.lgc_note, _lgc_noting).
    """
    if gs.game_type != "pz":
        return
    try:
        ok, why = _sm.lgc_pz_set_admin_password(remote, job.short_name, job.lgsm_name)
    except Exception:
        _log.debug("install %s: the admin password write raised", job.short_name, exc_info=True)
        ok, why = False, None
    job.lgc_note = _lgc_pz_note(ok, why)


def _lgc_pz_note(ok, why):
    """(sentence, warns) for step 5's admin-password result: only a failed WRITE says CHANGE_ME.

    It said CHANGE_ME on any refusal, so a retried install whose first run had already set a random
    password, or an operator's own, read as "still CHANGE_ME" and finished as a warning; and an
    unread config claimed a password nobody had read.
    """
    if ok:
        return LGC_PZ_ADMIN_SET, False
    if why == _sm.LGC_PZ_ALREADY_SET:
        return LGC_PZ_ADMIN_KEPT, False
    if why == _sm.LGSM_CONFIG_UNREAD:
        return LGC_PZ_ADMIN_UNREAD, True
    return LGC_PZ_ADMIN_NOT_SET, True


def _lgc_noting(job):
    """`job`, with a finish that also says what step 5 did to the admin password — when it did."""
    note = getattr(job, "lgc_note", None)
    if not note:
        return job
    sentence, warns = note

    def finish(msg, warn=False):
        job.finish(i18n.Sentences(msg, sentence), warn=warn or warns)
    return SimpleNamespace(**dict(vars(job), finish=finish))


def _configure_server(job, remote, gs):
    """Step 5 of the install job: port, command list and cron, EULAs, persistent bans.

    -> what the maintenance cron write reported (_cache_commands_and_cron), for step 7.
    """
    short_name, lgsm_name, _p = job.short_name, job.lgsm_name, job.p
    # 5. Configure: cache command list + maintenance cron + Minecraft EULA.
    _p(5, "Configuring server")

    _write_install_ports(job, remote)
    cron_written = _cache_commands_and_cron(remote, short_name, gs)
    _accept_game_eulas(remote, short_name, gs)
    _lgc_seed_pz_admin(job, remote, gs)
    # Source/GoldSrc: make the server reload its ban list on every start, so a banid
    # ban actually survives a restart (without this the engine drops it on reboot and
    # the player rejoins). Best-effort.
    if sm_game_engine(gs.game_type) == "valve":
        try:
            ensure_persistent_bans(remote, short_name, lgsm_name)
        except Exception:
            _log.debug("_run: ignored non-fatal error", exc_info=True)
    return cron_written


def _write_install_ports(job, remote):
    """Write the reserved port, and free Source aux ports, into the instance's LinuxGSM config."""
    short_name, lgsm_name = job.short_name, job.lgsm_name
    remote_id, final_port = job.remote_id, job.final_port
    # Make LinuxGSM actually use the free port we reserved at request time
    # (resolve_free_port already skipped ports taken by another server or listening
    # on the host). auto-install used the game's DEFAULT port, which can collide with
    # another server — so write our port into the instance config. Step 6 then reads
    # it back via `details` and opens it, instead of overwriting with the default.
    try:
        lgsm_write_config(remote, short_name, lgsm_name, {"port": final_port})
    except Exception:
        _log.debug("_run: ignored non-fatal error", exc_info=True)
    # Source games also bind a SourceTV + client port; if a sibling Source server
    # already holds the defaults (27020/27005), -strictportbind makes this one QUIT
    # on start. Move ours to free ports before the first start so it can come up.
    try:
        aux = _resolve_source_aux_ports(remote, remote_id, short_name, lgsm_name, final_port)
        if aux:
            lgsm_write_config(remote, short_name, lgsm_name, aux)
            _log.info("install %s: reassigned Source aux ports %s", short_name, aux)
    except Exception:
        _log.debug("_run: ignored non-fatal error", exc_info=True)


def _cache_commands_and_cron(remote, short_name, gs):
    """Cache the game's command list and install its maintenance cron, recording Autostart.

    The Autostart column is what the crontab GOT. install_game_cron schedules `monitor` when the
    game has it, and that line IS the Autostart switch — so the column says True only when the
    write reported success with `monitor` in it. It used to ignore the write's answer: a crontab
    write that failed RETURNS (False, why) on the tailscale and local transports rather than
    raising, and a new row's column is already True (the model's default), so the Details page
    said Autostart On over a crontab with no monitor line — a server that would not come back
    after a crash or a reboot. Step 7 (_enable_autostart) writes the line again, and reconciles.

    A write that failed (or never ran) changes nothing: it learned nothing about the crontab, and
    "a failed rewrite installs nothing" means a monitor line already there — a retry's earlier
    attempt wrote one — is still there. Recording that as Off was the VPS proof's mismatch: with
    step 7's write and its read-back failing too, nothing corrected it, and the Details page said
    Off while `monitor` kept restarting the server.

    -> the write's answer (_install_maintenance_cron): True or False when it landed, None when it
    failed or never ran. Step 7 reads it: a column this write just recorded is not unconfirmed.
    """
    wrote_monitor = None
    try:
        cmds = _sm.list_server_commands(remote, short_name, gs.lgsm_name)
        if cmds:
            gs.set_commands(cmds); db.session.commit()
            wrote_monitor = _install_maintenance_cron(remote, short_name, gs, cmds)
    except Exception:
        _log.debug("_run: ignored non-fatal error", exc_info=True)
    if wrote_monitor is not None:
        _record_autostart(gs, wrote_monitor)
    return wrote_monitor


def _install_maintenance_cron(remote, short_name, gs, cmds):
    """install_game_cron for the commands `cmds` lists.

    -> True when it wrote the monitor line, False when it wrote the crontab without one, None when
    the write failed or raised (nothing is known about the crontab then).
    """
    try:
        supported = {c["cmd"] for c in cmds}
        ok, why = install_game_cron(remote, short_name, gs.lgsm_name, supported) or (False, "")
    except Exception:
        _log.warning("install %s: the maintenance cron could not be written", short_name,
                     exc_info=True)
        return None
    if not ok:
        _log.warning("install %s: the maintenance cron was not written: %s", short_name, why)
        return None
    return "monitor" in supported


def _record_autostart(gs, on):
    """Set the Autostart column to `on` (what the crontab got), committing only a change."""
    if bool(gs.autostart) != bool(on):
        gs.autostart = bool(on)
        db.session.commit()


# The Minecraft games whose server stops at eula.txt on first start: vanilla Java (mc) and PaperMC
# (pmc). Keyed by LinuxGSM shortname; "mcbe", "spigot" and "paper" were here and match no LinuxGSM
# game (Bedrock is "mcb", and bedrock_server has no eula.txt).
_R15F_EULA_GAMES = ("mc", "pmc")


def _accept_game_eulas(remote, short_name, gs):
    """Accept the EULA of the games that stop at a prompt on first start: Minecraft and SCP:SL."""
    if gs.game_type in _R15F_EULA_GAMES:
        try:
            _sm.run_command(remote, _sm.game_user_cmd(
                short_name, f"echo 'eula=true' > /home/{short_name}/serverfiles/eula.txt 2>/dev/null; true"),
                timeout=15, sudo=False)
        except Exception:
            _log.debug("_run: ignored non-fatal error", exc_info=True)
    # SCP: Secret Laboratory has the same problem Minecraft has, in a form that is
    # harder to see. (LinuxGSM v26.4.0, #5022, passes --acceptEULA in scpslserver's
    # startparameters; this write stays for accounts on an older release and for a
    # startparameters an operator has replaced.) Its launcher stops and ASKS:
    #
    #   Before starting please read and accept the SCP:SL EULA.
    #   Do you accept the EULA? [yes/no]
    #
    # Nothing is there to answer it, so LocalAdmin sits at the prompt for ever.
    # LinuxGSM reports STARTED (a tmux session exists), the game itself never
    # launches, and no port is ever opened — found while installing the LinuxGSM
    # catalogue, where it looked like a server that ran and served nobody.
    #
    # LocalAdmin records the answer in its own config, so write it there, exactly
    # as the line above writes Minecraft's eula.txt. Proven on the test host: with
    # EulaAccepted set, SCPSL.x86_64 launches and the console reaches "Waiting for
    # players...". Best-effort and idempotent — an existing file is edited, not
    # replaced, so nothing else in it is lost.
    if gs.game_type in ("scpsl", "scpslsm"):
        _eula_py = scpsl_eula_payload()
        try:
            _sm.run_command(remote,
                            _sm.game_user_exec_cmd(short_name, ["python3", "-c", _eula_py]),
                            timeout=20, sudo=False)
        except Exception:
            _log.debug("_run: ignored non-fatal error", exc_info=True)


def _open_game_ports(job, remote, gs):
    """Step 6 of the install job: follow LinuxGSM's real port, and open the ports this server may.

    -> (port_conflict, port_unchecked): the reported port and who holds it, OBSERVED; and the
    reported port whose holder could not be read. Either one means it was not adopted.
    """
    short_name, _p = job.short_name, job.p
    # 6. Sync to LinuxGSM's real port(s) and open ALL of them (many
    #    games need game+query+rcon+etc., not just the main port).
    _p(6, "Detecting ports & opening firewall")
    port_conflict = None      # (port, who holds it) — OBSERVED, never inferred
    port_unchecked = None     # the reported port whose owner could not be read
    # Until this step reaches its decision below, nothing is known about whose ports are whose:
    # None tells the post-start re-read so (see _reopen_runtime_ports), where an empty set would
    # say "nothing withheld" and open every port `details` reports.
    job.withheld = None
    # And whether the look at what was listening (below) was READ: a Tailscale or local host
    # returns a failed `ss` as empty output, without raising, so step 6 can finish with no foreign
    # listener known — not with none there. The post-start read must not take that for "free".
    job.listening_read = False
    job.firewall_failed = False
    # Whether LinuxGSM gave this server a game port at all. No port is not "the same port": a game
    # that keeps its port in its own config (46 of LinuxGSM's 140) reports 0 until that config
    # exists, and a `details` that timed out reports nothing — and both used to leave the port the
    # panel chose standing as if LinuxGSM had confirmed it. See _read_port_after_start.
    job.port_read = False
    try:
        info = detect_game_ports(remote, short_name, gs.lgsm_name, game_type=gs.game_type)
        real_port = info.get("game_port")
        job.port_read = bool(real_port)
        rows = GameServer.query.filter_by(remote_id=remote.id).all()
        protected = _sm.protected_host_ports(remote)
        port_conflict, port_unchecked = _adopt_reported_port(job, remote, gs, real_port,
                                                             rows, protected)
        # Only open what this server is actually entitled to. On the conflict
        # branch the panel has just REFUSED the reported port, so opening
        # info["open_ports"] — which contains it — would hand a hole in the
        # firewall to the other process, attributed to this server.
        #
        # The unchecked branch withholds that ONE port for the same reason (the
        # panel cannot say it is free, and `ufw allow <port> comment <name>`
        # REPLACES a rule differing only by comment) — but not the rest. Query and
        # rcon were never in question, and collapsing this into the conflict branch
        # left them closed over a clash nobody observed.
        if port_conflict:
            to_open = [gs.port] if gs.port else []
        elif port_unchecked:
            to_open = _open_ports_but(info, gs, port_unchecked)
        else:
            to_open = info.get("open_ports") or ([gs.port] if gs.port else [])
        # ONE filter for every port this server opens, whichever branch chose it. Only the GAME
        # port went through the adoption check above; the query port and the rest were opened
        # as reported — and `details` runs as the game account, over a config that account can
        # write. "Query 27016" (another server's port) re-tagged that server's rule as this one's,
        # so uninstalling this one deleted it; "Query 22" opened SSH to the internet.
        withheld = withheld_game_ports(rows, gs, protected)
        to_open, port_conflict = _withhold(to_open, withheld, port_conflict)
        # ...and a last look at what is listening, right before the firewall changes. The port
        # was verified free when the install was asked for, 20 minutes of SteamCMD ago, and the
        # adoption check does not scan again when the game reports that same port. Nothing of
        # ours can be listening yet — the first start comes later — so whatever holds a port now
        # is someone else, and opening it would hand them the hole under this server's name.
        # A read that fails keeps the ports as chosen: a busy Tailscale host times this out
        # routinely, and holding back every port of a new server over it is the worse failure.
        to_open, port_conflict, foreign = _hold_back_listening(remote, short_name, to_open,
                                                               port_conflict)
        job.listening_read = foreign is not None
        job.withheld = frozenset(withheld) | (foreign or frozenset())
        remote_ufw_allow_game_ports(remote, to_open, short_name)
        # A port that also serves an admin page (MTA's HTTP: its web admin) is named in the install's
        # last word (_lgc_noting); step 5's note, for a game that has one, is never replaced.
        _admin = _sm.lgc_admin_port_notes(gs.game_type, info.get("ports"), to_open)
        if _admin and not getattr(job, "lgc_note", None):
            job.lgc_note = (_admin[0], False)
    except Exception:
        # Still not fatal — the files are there — but no longer silent: it was logged at debug,
        # which production never shows, and the install reported a clean success.
        job.firewall_failed = True
        _log.warning("install %s: the firewall step failed; its ports may not be open",
                     short_name, exc_info=True)
    return port_conflict, port_unchecked


# Who holds a port a game server may not have, when it is SSH's or the panel's own.
#
# This and every holder and reason below are i18n.Sentences: they fill a slot of the install's
# outcome ({holder}, {why}), and tr() translates a slot's value only when it is one. Built as
# plain English they printed untranslated inside an es/fr sentence ("…ya lo usa 'rust1' on this
# host…"). As a str each is still its English, for the audit rows and logs that `%s` them.
_PROTECTED_HOLDER = i18n.Sentence("this host's SSH or the panel itself")


def sibling_port_blocks(rows, gs):
    """{port: name} for every port ANOTHER panel server among `rows` reserves.

    Its whole block (its game's span), because a stopped server still owns the ports it is
    configured for; and the same block from a port saved on its Settings tab while it ran
    (pending_port), which its next start binds.
    """
    held = {}
    for e in rows:
        if e.id == gs.id:
            continue
        for p in sorted(held_ports(e, _port_span(e.game_type))):
            held.setdefault(p, e.name)
    return held


def withheld_game_ports(rows, gs, protected):
    """{port: who holds it} for every port game server `gs` must never open, adopt or claim.

    Each other panel server's block on the host (`rows` are that host's servers), and `protected`
    — hosts.protected_host_ports: SSH and the panel. Used for every port a server may take: the
    install's firewall step, its post-start re-read, and the Firewall page's "Open all ports".

    Except `gs`'s OWN stored port from the first half: the panel allocated it, adopted it or
    imported it, and two imported servers configured on one default port are an ordinary host
    (they do not run at once, unless one uses it for TCP only and the other for UDP only, or each
    is bound to an address of its own). What `details` reports can move nothing onto it — the
    adoption and the re-sync both refuse a port in this set — and a rule another server already
    holds on it is left to that server by remote_ufw_allow_game_ports. SSH and the panel are
    refused regardless.
    """
    held = {p: i18n.Sentence("'{name}' on this host", name=n)
            for p, n in sibling_port_blocks(rows, gs).items() if p != gs.port}
    for p in protected:
        held[p] = _PROTECTED_HOLDER
    return held


def _withhold(to_open, holders, port_conflict):
    """Drop every port `holders` ({port: who}) names from `to_open`. -> (to_open, port_conflict).

    The first one dropped becomes the conflict to report when there is none yet, as a THREE-tuple:
    the install says the server cannot be reached on that port, and the post-start re-read
    does not open it either.
    """
    dropped = [p for p in to_open if p in holders]
    if dropped and not port_conflict:
        port_conflict = (dropped[0], holders[dropped[0]], "held")
    return [p for p in to_open if p not in holders], port_conflict


def _ports_not_in(ports, skip):
    """`ports` without any in `skip`, in order."""
    return [p for p in ports if p not in skip]


def _hold_back_listening(remote, short_name, to_open, port_conflict):
    """Drop from `to_open` every port something is listening on right now.

    -> (to_open, port_conflict, the ports held by someone else — None when the scan could not be
    read). Nothing held back then. A port a rule TAGGED with this server's name already opens is not held back:
    that is a retry of an install whose server an earlier attempt started (a panel restart
    mid-install fails the row) finding that server on its own port. The port is open already, and
    was checked when it was opened; holding it back would only report "another process" about the
    server itself.
    """
    live = _listening_now(remote)
    if live is None:
        return to_open, port_conflict, None
    foreign = frozenset(live)
    if foreign.intersection(to_open):
        foreign -= _sm.remote_ufw_tagged_ports(remote, short_name)
    to_open, port_conflict = _withhold(
        to_open, {p: i18n.Sentence("another process on this host") for p in foreign}, port_conflict)
    return to_open, port_conflict, foreign


def _listening_now(remote):
    """The host's listening ports on a FRESH read, or None when it could not be read."""
    _sm._invalidate_port_scan(remote.id)
    try:
        return _remote_listening_ports(remote)
    except Exception:
        _log.debug("install: the pre-open port scan failed", exc_info=True)
        return None


def _adopt_reported_port(job, remote, gs, real_port, rows=None, protected=None):
    """Adopt the port LinuxGSM reports unless someone else holds it. -> (port_conflict, port_unchecked).

    `rows` are the host's game servers and `protected` its SSH and panel ports (each read here
    when not given): a reported port in another server's block, or on SSH, is refused like one
    somebody is listening on.
    """
    short_name, lgsm_name = job.short_name, job.lgsm_name
    port_conflict = None
    port_unchecked = None
    if rows is None:
        rows = GameServer.query.filter_by(remote_id=remote.id).all()
    if protected is None:
        protected = _sm.protected_host_ports(remote)
    if real_port and real_port != gs.port and real_port in protected:
        _log.warning("install %s: %s reports port %s, which is %s — keeping %s and not "
                     "adopting it", short_name, lgsm_name, real_port, _PROTECTED_HOLDER, gs.port)
        return (real_port, _PROTECTED_HOLDER), None
    # Adopt the port LinuxGSM reports — but NOT one another server on this host
    # already reserves. resolve_free_port picked a genuinely free port at
    # request time; this step exists because auto-install uses the game's
    # default instead, so the panel has to follow reality. A game that ignores
    # the port the panel wrote into its LinuxGSM config reports its own default
    # here, and adopting that blindly points TWO panel servers at one port.
    #
    # Reproduced on the test box with a Velocity proxy, which reads
    # velocity.toml and not the LinuxGSM key: it reported 25565, the host's
    # Minecraft server already had it, and the proxy logged
    #
    #     [ERROR]: Can't bind to /0.0.0.0:25565
    #     bind(..) failed with error(-98): Address already in use
    #
    # while LinuxGSM still said STARTED. Worse, the panel would then call that
    # proxy ONLINE, because something IS listening on 25565 — a port check
    # cannot tell whose socket it is. Not adopting the port is what stops the
    # panel manufacturing that state.
    # See decide_port_adoption for why this is three answers and not two.
    #
    # Each other server's whole BLOCK, not only its first port: a stopped Rust server on 28015
    # still owns 28016, its query port, and adopting it points two servers at one socket.
    _panel_ports = sibling_port_blocks(rows, gs)
    _adopt, _taken_by, _unreadable = decide_port_adoption(
        real_port, gs.port, _panel_ports,
        lambda: _remote_listening_ports(remote))
    if _adopt:
        old_port = gs.port; gs.port = real_port; db.session.commit()
        # Only rules TAGGED with this server's name. The ports are opened after this step, so on
        # a fresh install the port being left holds no rule of this server's at all; the untagged
        # sweep this used to run there deleted whatever ALLOW the port had — an operator's, or a
        # neighbour's rule the panel had not tagged.
        try:
            remote_ufw_close_game_port(remote, old_port, short_name)
        except Exception:
            _log.debug("_run: ignored non-fatal error", exc_info=True)
    elif _taken_by is not None:
        port_conflict = (real_port, _taken_by)
        _log.warning("install %s: %s reports port %s, which %s already has "
                     "— keeping %s and not adopting it",
                     short_name, lgsm_name, real_port, _taken_by, gs.port)
    elif _unreadable:
        # Kept apart from the branch above ON PURPOSE. Both keep the panel's
        # port, but only one of them SAW anything: this one is a scan that
        # never came back (an `ss` that timed out on a host still busy from a
        # 25-minute SteamCMD run returns ("", "…timed out", -1) and does not
        # raise). Folding it into port_conflict told the operator that
        # "something the panel could not check for already uses" the port and
        # filed a clash in the audit log — about a port that is very often
        # free.
        port_unchecked = real_port
        _log.warning("install %s: %s reports port %s, but the host's listening "
                     "ports could not be read — keeping %s and not adopting it",
                     short_name, lgsm_name, real_port, gs.port)
    return port_conflict, port_unchecked


def _open_ports_but(info, gs, port_unchecked):
    """The ports to open when the reported one could not be checked: every other one, and ours."""
    to_open = [p for p in (info.get("open_ports") or [])
               if p != port_unchecked]
    if gs.port and gs.port not in to_open:
        to_open.append(gs.port)
    return to_open


def _seed_scpsl_port_config(remote, short_name, gs):
    """Seed SCP:SL's per-port LocalAdmin config for the port step 6 settled on. Best-effort."""
    # SCP:SL keeps its config PER PORT — ~/.config/SCP Secret Laboratory/config/<port>/
    # — and when a port has no config yet, LocalAdmin prints its settings and asks
    #
    #     Do you want to edit that configuration? [edit/keep]:
    #
    # which nothing answers inside a tmux session, so the start hangs there for
    # ever. The panel assigns a free port rather than the game's default, so it
    # walks into this on EVERY install. Seeding the directory from the config
    # LinuxGSM already ships is what stops it being asked. Proven on the test host:
    # with config/<port>/config_localadmin.txt in place the same start reaches
    # "Waiting for players..." instead of the prompt.
    #
    # HERE, not at step 5: the port is only final once step 6 has decided whether
    # to adopt the one LinuxGSM reports.
    if gs.game_type in ("scpsl", "scpslsm") and gs.port:
        _sl_sh = scpsl_seed_config_payload(gs.port)
        try:
            _sm.shell_as_game_user(remote, short_name, _sl_sh, timeout=20)
        except Exception:
            _log.debug("_run: ignored non-fatal error", exc_info=True)


def _enable_autostart(job, remote, gs, cron_written=None):
    """Step 7 of the install job: switch the LinuxGSM monitor cron on, and record what it got.

    Best-effort, but no longer blind: set_autostart's (ok, why) was thrown away, so a write that
    failed left the column at whatever it was — True on a new row — with no monitor line behind
    it. A write that worked turns the column on; one that failed leaves step 5's answer (the line
    step 5 wrote is still there: a failed rewrite installs nothing). Then the crontab is READ back
    and the column made to match it, which settles both steps; a read that fails changes nothing
    (_sync_toggles_from_cron refuses None). When this write AND that read both fail, and step 5's
    write did not land either (`cron_written`, its answer: None), the column is what the panel last
    knew and nothing in this run confirmed it, so that is logged at warning. When step 5's write
    landed, the column is what that write got, and saying "unconfirmed" would be false.
    """
    short_name, _p = job.short_name, job.p
    # 7. Enable autostart by default (the LinuxGSM monitor cron; install_game_cron
    #    above already adds it when supported — this ensures it either way).
    _p(7, "Enabling autostart (monitor)")
    wrote = _switch_autostart_on(remote, short_name, gs)
    try:
        jobs = _sm.list_cron_jobs(remote, short_name, gs.lgsm_name)
        _sync_toggles_from_cron(gs, jobs)
    except Exception:
        jobs = None
        _log.debug("install %s: the crontab could not be read back", short_name, exc_info=True)
    if jobs is None and not wrote and cron_written is None:
        _log.warning("install %s: the monitor line could not be written or the crontab read back, "
                     "so Autostart is left %s, as last known, unconfirmed", short_name,
                     "On" if gs.autostart else "Off")


def _switch_autostart_on(remote, short_name, gs):
    """Step 7's write: set_autostart(True), recording On when it worked. -> True when it did."""
    try:
        ok, why = set_autostart(remote, short_name, True, gs.lgsm_name) or (False, "")
        if ok:
            _record_autostart(gs, True)
            return True
        _log.warning("install %s: could not enable autostart: %s", short_name, why)
    except Exception:
        _log.warning("install %s: enabling autostart failed", short_name, exc_info=True)
    return False


def _install_gmod_content(job, remote):
    """Step 8, for GMod with content picked: mount it before the first start. -> the start step."""
    short_name, game_type, content_games, _p = (job.short_name, job.game_type, job.content_games,
                                                job.p)
    # 8 (GMod only, if requested). Mountable content: reuse an existing content user's
    # games or download them (SteamCMD), grant read access, and write GMod's mount.cfg —
    # BEFORE start, so the server comes up with content already mounted and the content
    # group in effect. Best-effort: a content failure never fails the install.
    start_step = 8
    if content_games and game_type == "gmod":
        start_step = 9
        labels = ", ".join(GMOD_CONTENT_GAMES[g][0]
                           for g in content_games if g in GMOD_CONTENT_GAMES)
        _p(8, i18n.Sentence("Installing GMod content ({games})", games=labels) if labels
           else "Installing GMod content")
        # Content is host-wide (one content user, one ~/serverfiles), so this takes the same
        # one-job-per-host claim every Content-card job takes. Without it a Content-tab uninstall
        # on another GMod server could `rm` what this step is downloading, or an Apply start a
        # second SteamCMD into the same directory. A busy host skips the step: it is best-effort.
        from panel.routes.server_files import _claim_gmod_content_host, _release_gmod_content_host
        if not _claim_gmod_content_host(remote.id):
            _log.warning("gmod content for %s: another content job is running on %s, so the "
                         "content step was skipped", short_name, remote.name)
            job.content_note = i18n.Sentence("The GMod content was not installed: another content job was "
                                             "running on this host. Apply it from the Content card once that "
                                             "finishes.")
            return start_step
        try:
            job.content_note = _r12b_gmod_content_step(remote, short_name, content_games, _p)
        except Exception:
            _log.warning("gmod content setup failed for %s", short_name, exc_info=True)
            job.content_note = _R13B_CONTENT_FAILED
        finally:
            _release_gmod_content_host(remote.id)
    return start_step


_R13B_CONTENT_FAILED = i18n.Sentence("The GMod content could not be set up, so none is mounted: apply "
                                     "it from the Content card.")


def _r12b_gmod_content_step(remote, short_name, content_games, _p):
    """Step 8's body, the host claimed: fetch the picked content, then mount what is on disk.

    -> None when everything picked was mounted, else the sentence the install ends with
    (_r13b_noting_content_note).
    """
    cu = ensure_content_user(remote)
    if not cu:
        _log.warning("gmod content: no content user could be prepared on %s", remote.name)
        return _R13B_CONTENT_FAILED
    from panel.routes.server_files import _r28b_content_owner, _r28b_owner_untouched, _split_on_disk
    # Backstop: ensure_content_user never answers with another panel server's account (a managed
    # CS:S server's `css`). Were it to, nothing is installed into it, written to its cron or even
    # mounted from it (see _r28b_content_owner and gmod._r28j_server_accounts).
    _owner = _r28b_content_owner(remote, cu["user"])
    if _owner is not None:
        return _r28b_owner_untouched(_owner)
    _ok_i, on_disk, _imsg = install_gmod_content(remote, cu["user"], content_games,
                                                 on_progress=lambda m: _p(8, m))
    # Mount only what is on disk, as the Content tab does (_split_on_disk): a game whose download
    # failed (out of disk) would otherwise be written into mount.cfg pointing at a directory that
    # is not there.
    _mountable, _missing = _split_on_disk(cu, on_disk, content_games)
    if _missing:
        _log.warning("gmod content for %s: not confirmed on disk, so not mounted: %s",
                     short_name, ", ".join(_missing))
    ok_m, msg_m = gmod_mount_setup(remote, short_name, cu["user"], _mountable)
    if not ok_m:
        _log.warning("gmod content mount for %s: %s", short_name, msg_m)
        return i18n.Sentence("The GMod content could not be mounted: apply it from the Content card.")
    if _missing:
        return i18n.Sentence("Some GMod content is not on the host, so it was not mounted ({games}): apply it "
                             "from the Content card.",
                             games=", ".join(GMOD_CONTENT_GAMES.get(g, (g,))[0] for g in _missing))
    return None


def _start_and_verify(job, remote, gs, start_step):
    """Start the server, then check that it came up. -> (really_up, s_rc, start_out)."""
    short_name, _p = job.short_name, job.p
    # Start the server — then VERIFY it actually came up. LinuxGSM's `start` exit
    # code alone can lie: a port taken under -strictportbind, or a crash-on-boot, can
    # still exit 0 or just flap. So capture the start log and confirm the game port is
    # really listening a few seconds later; if it isn't, mark it offline and surface
    # the reason from the log instead of a bare "offline".
    _p(start_step, "Starting server")
    start_out = ""
    try:
        start_out, _, s_rc = _sm.run_as_game_user(remote, short_name, "start", timeout=120, selfname=gs.lgsm_name)
    except Exception:
        s_rc = 1
        _log.debug("_run: start command failed", exc_info=True)
    # Poll up to 90s, not 15. Measured on the test host while installing the
    # LinuxGSM catalogue: most games bind immediately, but Nuclear Dawn took 20s
    # and Insurgency 40s, and the heavier Unreal/Unity titles are slower again.
    # At 15s those all finished the install with "installed, but it didn't start"
    # on a server that was simply still booting — the one sentence that makes an
    # operator go looking for a fault that isn't there.
    #
    # This is a background job, so the wait costs the browser nothing; the progress
    # row already says "Starting server" while it runs.
    really_up, scan_read = _poll_for_game_port(remote, gs)
    if not really_up and not scan_read:
        # Not one of the 30 polls came back with an answer, so there is nothing
        # here about whether the port opened. Fall back to what WAS read — the
        # exit code of `start` — exactly as the unreachable-host branch always
        # has. This is also what keeps the "it hasn't opened port X yet" sentence
        # below honest: it is now only reachable when the host really was read.
        really_up = (s_rc == 0)
    gs.status = "online" if really_up else "offline"
    db.session.commit()
    return really_up, s_rc, start_out


def _poll_for_game_port(remote, gs):
    """Poll the host for the server's game port, for up to ~90s. -> (really_up, scan_read)."""
    really_up = False
    scan_read = False        # did ANY poll actually READ the host's ports?
    try:
        for _ in range(30):                   # ~90s
            time.sleep(3)
            _sm._invalidate_port_scan(remote.id)  # force a fresh scan each try
            live = _remote_listening_ports(remote)
            # `or set()` used to stand here, which turned "could not read the
            # host" into the measured claim "nothing is listening". The `except`
            # below shows the author knew this failure mode — but it only fires
            # for paramiko, which RAISES. The tailscale and local transports
            # return ("", "…timed out", -1) instead, so a loaded host (it has just
            # finished a 20 GB install) took the `or set()` path: 30 unreadable
            # polls were reported as 30 readings of an empty socket table, and a
            # running server was committed offline and told "it hasn't opened port
            # X yet". Three states, the same way decide_port_adoption above does.
            if live is None:
                continue
            scan_read = True
            if gs.port and _sm.game_port_listening(gs.game_type, gs.port, live, getattr(gs, "short_name", None)):
                really_up = True
                break
    except Exception:
        scan_read = False
        _log.debug("_run: the listening-port poll failed", exc_info=True)
    return really_up, scan_read


def _reopen_runtime_ports(remote, short_name, gs, port_conflict, port_unchecked,
                          withheld=None):
    """Open any port that only showed up once the server ran. Best-effort; ufw allow is idempotent.

    `withheld` is every port step 6 found belonging to someone else — another server's block, SSH,
    the panel, or a port something was already listening on before this server first started —
    none of which it may open now either. None when step 6 never reached that decision (it
    raised): then only the server's own port is opened, because the ports something else was
    listening on before the first start cannot be told apart from ours any more.

    Whatever step 6 decided, the ports no game server may open are worked out again HERE: SSH and
    the panel (protected_host_ports, which a failed read narrows but never empties) and every
    other server's block on the host as it is NOW. This gate used to be only as good as step 6's
    finishing — an exception there left `withheld` empty and this opened "Query 22" — and a
    server another install added while this one downloaded was in nobody's set.
    """
    # Now that it's actually run once, re-read the ports and open any that only
    # become visible at runtime. A no-op for the static-config majority (step 6 already
    # opened them before start); future-proofs a game whose effective ports settle on
    # first start. Best-effort — ufw allow is idempotent.
    try:
        extra = _runtime_ports(remote, short_name, gs, withheld)
        if port_conflict:
            # Step 6 refused this port precisely so the panel would not open it in
            # front of someone else's process. detect_game_ports re-reads the same
            # unchanged config and always folds game_port back into open_ports, so
            # without this filter the next statement undid that decision — and
            # worse than "opened it again": `ufw allow <port> comment <name>`
            # REPLACES an existing rule that differs only by comment (verified on
            # the test host — two allows for one port leave one rule carrying the
            # second name). So this re-opened the other server's port under THIS
            # server's name, and uninstalling this one would then delete the rule
            # protecting the other, still-running server.
            extra = [p for p in extra if p != port_conflict[0]]
        if port_unchecked:
            # Same reasoning, weaker evidence: step 6 did not adopt this port
            # because it could not read who has it, so it must not be re-opened
            # here under this server's name either. The rest of `extra` is fine.
            # An `if`, not an `elif`: step 6 reports BOTH when the unchecked branch's ports then
            # met a withheld one ("Query 22"), and the elif re-opened the unchecked port.
            extra = [p for p in extra if p != port_unchecked]
        extra = _ports_not_in(extra, withheld or ())
        rows = GameServer.query.filter_by(remote_id=remote.id).all()
        extra = _ports_not_in(extra, withheld_game_ports(rows, gs, _sm.protected_host_ports(remote)))
        if extra:
            remote_ufw_allow_game_ports(remote, extra, short_name)
    except Exception:
        _log.debug("_run: post-start port re-detect failed", exc_info=True)


def _read_port_after_start(job, remote, gs, started):
    """Step 6 got no game port from LinuxGSM: read it again now the server has run once.

    -> `started` (really_up, s_rc, start_out), with really_up read again on the adopted port.

    The panel's own port stood unconfirmed: the one it allocated, written into a LinuxGSM config
    key that these games never read — for most of them the install form's 27015, which the monitor
    then reads for up/down for good. Their own config exists once they have started, and the port
    LinuxGSM reports then is adopted unless _post_start_port_refused says otherwise. The same port
    as the panel's: confirmed.
    """
    try:
        port = detect_game_ports(remote, job.short_name, gs.lgsm_name).get("game_port")
    except Exception:
        _log.debug("install %s: the post-start port read failed", job.short_name, exc_info=True)
        return started
    if not port:
        return started
    if port == gs.port:
        job.port_read = True
        return started
    why = _post_start_port_refused(job, remote, gs, port)
    if why:
        job.port_refused = (port, why)
        _log.warning("install %s: %s reports port %s after its first start; not adopted (%s) — "
                     "keeping %s", job.short_name, gs.lgsm_name, port, why, gs.port)
        return started
    old_port, gs.port = gs.port, port
    db.session.commit()
    job.port_read = True
    try:
        remote_ufw_close_game_port(remote, old_port, job.short_name)
    except Exception:
        _log.debug("_run: ignored non-fatal error", exc_info=True)
    return _rescan_started(remote, gs, started)


def _post_start_port_refused(job, remote, gs, port):
    """Why the port LinuxGSM reports after the first start may NOT be adopted, or None when it may.

    Not a port; another server's block, SSH or the panel's (withheld_game_ports); or one something
    was listening on before this server first started (step 6's job.withheld). And any port when
    step 6 never got that far (job.withheld is None), or got there without reading what was
    listening (job.listening_read): with this server running now, a port in use can no longer be
    told apart from one that was taken before it started.
    """
    if not MIN_PORT <= port <= MAX_PORT:
        return i18n.Sentence("it is not a port")
    if job.withheld is None or not getattr(job, "listening_read", False):
        return i18n.Sentence("the ports already in use on the host could not be read before it "
                             "started, so whether another process had it cannot be told")
    if port in job.withheld:
        return i18n.Sentence("something else was listening on it before this server started")
    rows = GameServer.query.filter_by(remote_id=remote.id).all()
    holder = withheld_game_ports(rows, gs, _sm.protected_host_ports(remote)).get(port)
    return i18n.Sentence("it is held by {holder}", holder=holder) if holder else None


def _rescan_started(remote, gs, started):
    """`started` with really_up (and the status column) read again on gs's port, when the host answers."""
    really_up, s_rc, start_out = started
    live = _listening_now(remote)
    if live is not None:
        really_up = _sm.game_port_listening(gs.game_type, gs.port, live, getattr(gs, "short_name", None))
        gs.status = "online" if really_up else "offline"
        db.session.commit()
    return really_up, s_rc, start_out


def _runtime_ports(remote, short_name, gs, withheld):
    """The ports the post-start re-open starts from: `details` read again, or ours alone."""
    if withheld is None:
        return [gs.port] if gs.port else []
    return detect_game_ports(remote, short_name, gs.lgsm_name,
                             game_type=gs.game_type).get("open_ports") or []


def _audit_install(job, gs, success, detail=""):
    """The install's `install_complete` audit entry, naming a failed firewall step if there was one.

    The job's message says so (_noting_firewall_failure), but that message is gone with the job;
    the audit log is what stays, and it recorded a clean success over ports never opened.
    """
    if getattr(job, "firewall_failed", False):
        detail = "; ".join(d for d in (detail, "firewall step failed") if d)
    if getattr(job, "content_note", None):
        detail = "; ".join(d for d in (detail, "gmod content step incomplete") if d)
    log_action(None, "install_complete", target=gs.name, success=success, detail=detail[:300],
               server=gs)


def _report_install_outcome(job, gs, ports, started):
    """Finish the install job with the sentence that fits what happened, and audit it.

    `ports` is step 6's (port_conflict, port_unchecked); `started` is (really_up, s_rc, start_out).
    """
    short_name, lgsm_name, _finish = job.short_name, job.lgsm_name, job.finish
    port_conflict, port_unchecked = ports
    really_up, s_rc, start_out = started
    if port_conflict and len(port_conflict) > 2:
        # A port the firewall step held back (see _withhold): another server's, SSH's, or one
        # something was listening on before this server's first start. Not "this game ignores the
        # panel's port" — here it may well be the port the panel chose.
        _finish(i18n.Sentence("{name} installed, but port {port} is already used by {holder}, so the panel did "
                              "not open it in the firewall. Free that port on the host, or change it in the "
                              "game's own config (Files & Config).", name=short_name, port=port_conflict[0],
                              holder=port_conflict[1]), warn=True)
        _audit_install(job, gs, False, "port %s clashes with %s"
                       % (port_conflict[0], port_conflict[1]))
    elif port_conflict:
        # The files are there and LinuxGSM will keep reporting STARTED, so this is
        # not a failed install — but the server cannot serve anyone until the
        # clash is resolved, and saying nothing would leave someone staring at a
        # server that looks fine and answers nobody.
        _finish(i18n.Sentence("{name} installed, but it wants port {port}, which {holder} already uses. This "
                              "game ignores the port the panel sets, so change it in the game's own config "
                              "(Files & Config), or free that port on the host.", name=short_name,
                              port=port_conflict[0], holder=port_conflict[1]), warn=True)
        _audit_install(job, gs, False, "port %s clashes with %s"
                       % (port_conflict[0], port_conflict[1]))
    elif port_unchecked:
        # This used to be the sentence above, with "something the panel could not
        # check for" spliced in where the holder's name goes — so the operator was
        # sent to free a port off a process that was never seen, and the audit log
        # recorded a clash that may never have happened. Say what actually
        # happened: the panel could not read the host, so it left its own port
        # alone. The install itself succeeded, and the audit entry says so.
        _finish(i18n.Sentence("{name} installed, but {script} reports port {reported} and the panel could not "
                              "read this host's listening ports to check whether it is free. It kept port "
                              "{port} and did not open {reported} in the firewall. If the server can't be "
                              "reached, check that port in the game's own config (Files & Config) and on the "
                              "host's firewall.", name=short_name, script=lgsm_name, reported=port_unchecked,
                              port=gs.port), warn=True)
        _audit_install(job, gs, True, "port %s reported but the host's listening ports "
                                      "could not be read" % port_unchecked)
    elif really_up:
        _finish(i18n.Sentence("{name} installed and started", name=short_name))
        _audit_install(job, gs, True)
    else:
        _report_not_started(job, gs, s_rc, start_out)


# LinuxGSM v26.5.0's FiveM will not start without a Cfx.re licence key in its server.cfg ("FiveM
# license key is not set"), and the install's first start is where that shows: said with the result.
_LG265_FIVEM_KEY = i18n.Sentence("FiveM needs a Cfx.re licence key: set sv_licenseKey in serverfiles/server.cfg "
                                 "(Files & Config), then start the server.")


def _report_not_started(job, gs, s_rc, start_out):
    """Finish an install whose server is not answering yet: a failed start, or one still booting."""
    short_name, _finish = job.short_name, job.finish
    # Two different outcomes shared one sentence. If LinuxGSM's own `start`
    # REPORTED a problem, say it didn't start — that is a fault, and the reason
    # is in the log. If start succeeded and only the port hasn't appeared yet,
    # the install worked and the server is still coming up: say THAT, and don't
    # dress it as a failure. Slow-booting games (ARK, Rust, the Unreal titles)
    # are the normal case for this, and the monitor flips the status to online
    # by itself the moment the port opens.
    reason = _extract_start_error(start_out)
    if reason or s_rc != 0:
        note = (i18n.Sentence("{name} installed, but it didn't start — {why}", name=short_name, why=reason)
                if reason else
                i18n.Sentence("{name} installed, but it didn't start — check the console for the reason.",
                              name=short_name))
        _detail = ("start failed: " + reason) if reason else "start failed"
        if gs.game_type == "fivem":
            note = i18n.Sentences(note, _LG265_FIVEM_KEY)
    elif not getattr(job, "port_read", True):
        note, _detail = _port_unconfirmed_note(job, gs)
    else:
        note = i18n.Sentence("{name} installed and starting — it hasn't opened port {port} yet, which some "
                             "games take a few minutes to do. It will show as online on its own once it "
                             "does.", name=short_name, port=gs.port)
        _detail = "started; port %s not open after 90s" % gs.port
    _finish(note, warn=True)
    _audit_install(job, gs, False, _detail)


def _port_unconfirmed_note(job, gs):
    """(message, audit detail) for an install whose game port LinuxGSM never confirmed.

    The usual sentence promises the server shows online "once it opens port X" — about a port
    nobody read: the game may well be listening on its own one already. Either LinuxGSM reported
    no port at all, or it reported one after the first start that the panel would not take
    (_post_start_port_refused), and then the message names that port and why.
    """
    short_name, refused = job.short_name, getattr(job, "port_refused", None)
    if refused:
        port, why = refused
        return (i18n.Sentence("{name} installed and starting, but LinuxGSM reports port {reported} for it, "
                              "which the panel did not take: {why}. It is monitored on port {port} for now; "
                              "'Open all ports' on the host's Network tab reads LinuxGSM's port again and "
                              "stores it unless another server, SSH or the panel has it.", name=short_name,
                              reported=port, why=why, port=gs.port),
                "started; port %s not open after 90s; LinuxGSM reports %s, not taken: %s"
                % (gs.port, port, why))
    return (i18n.Sentence("{name} installed and starting, but LinuxGSM has not reported its game port, so "
                          "the panel cannot confirm the game uses port {port}. 'Open all ports' on the "
                          "host's Network tab reads it again.", name=short_name, port=gs.port),
            "started; port %s not open after 90s; port not reported by LinuxGSM" % gs.port)


def _register_uninstall_and_edit(app):
    """Uninstall a server, and edit its display labels."""
    @app.route("/servers/<int:server_id>/delete", methods=["POST"])
    @login_required
    @permission_required(UNINSTALL_SERVER)
    # Above server_access_required, which reads the view's own parameters (a wrapper has none).
    @step_up_required
    @server_access_required   # get_game() does NOT check access; the permission alone is not enough
    def uninstall_server(server_id):
        gs = get_game(server_id)
        name = gs.name   # capture before the row is deleted (used in the success/error message)
        # Refuse to uninstall while an install is in progress — deleting the user/files out from
        # under the running install job corrupts it (and can orphan processes). The UI disables the
        # button too, but guard the endpoint as well (belt and suspenders).
        _installing = _install_job_running(server_id)
        # A LIVE job is the only safe "still installing" signal. The status column was part of
        # this test, which made any row stranded at "installing" permanently undeletable — and the
        # panel restarting mid-install strands one every time, because the worker thread dies with
        # the process while the row keeps saying installing. There is no cancel route, so that row
        # could only be removed by editing the database. _install_jobs is the authority on whether
        # a thread is running: _prune_jobs only drops an entry after two hours with no progress
        # update, and every download attempt reports progress, so an absent entry means a dead job.
        if _installing:
            _m = i18n.tr("'{name}' is still installing — wait for it to finish before uninstalling.",
                         name=name)
            # index, not manage_servers: this route needs UNINSTALL_SERVER, and
            # /servers/manage needs MANAGE_SERVERS or INSTALL_SERVER — neither of which
            # an uninstall-only operator has. The form is a native POST, so the browser
            # FOLLOWS this redirect and the uninstall they just did successfully ended
            # on "You do not have permission to do that." /servers/manage is itself only
            # a 302 to index, so this changes nothing for anyone who could reach it.
            return _index_reply(_m, False, "warning", 409)
        # ...nor while the panel is stopping this host's servers to reboot it, as every action that
        # starts, stops or reconfigures a server there is refused (host_reboot.reboot_busy). The plan
        # holds this server's monitor lock aside and its restore record on the row: an uninstall in
        # the middle stopped and removed the account under it, and the plan's next write to the
        # deleted row failed the whole reboot job.
        _busy = _r35b_reboot_refusal(gs)
        if _busy:
            return _index_reply(_busy, False, "warning", 409)
        # Held for the whole host-side sequence, and retry_install refuses while it is. The
        # _install_job_running test above ran ONCE, and everything after it yields on SSH for up
        # to a couple of minutes (a graceful stop alone may take 60s): a Retry pressed in that
        # window passed its own check — no live job — and started an install into the account
        # this was about to `userdel -r -f`, then lost its row to the delete below. The claim
        # re-asks about a live job under the same lock the retry queues its job under, so the
        # two cannot both win.
        if not _claim_uninstall(server_id):
            return _index_reply(i18n.tr("'{name}' is already being uninstalled or installed — wait for "
                                        "that to finish.", name=name), False, "warning", 409)
        try:
            # Registered for the wipe's and the restore's own "other work" checks, then asked about
            # them: each side registers before it asks, so two that start together never both go
            # ahead. Not beside a restore from a backup (or one a panel restart cut off, not settled
            # yet) or a scheduled wipe: their switch-over, undo or LinuxGSM run would go on in an
            # account this removes; nor beside an add-on install or change, which would write into it.
            with r36j_route_job(server_id, "uninstall"):
                busy = _uninstall_other_work(server_id, name)
                if busy:
                    return _index_reply(i18n.tr(busy), False, "warning", 409)
                return _r25b_uninstall_claimed(app, gs, gs.remote, server_id, name)
        finally:
            _release_uninstall(server_id)

    @app.route("/servers/<int:server_id>/edit", methods=["POST"])
    @login_required
    @permission_required(MANAGE_SERVERS)
    @server_access_required   # same: MANAGE_SERVERS is not a grant for EVERY server
    def edit_server(server_id):
        """Rename a game server's DISPLAY labels. Nothing here touches the host.

        Two things were wrong with the previous version, and both only ever showed up through a
        direct API call — no template or script references this route.

        `name` and `game_display` were written straight from the form. Every other label the panel
        stores goes through SAFE_LABEL_RE first (add_remote / edit_remote do), and SQLite does not
        enforce VARCHAR length, so this was the one write that accepted any bytes at any size.

        `port` was worse: it moved the panel's RECORD of the port and nothing else. The firewall
        rule stays on the old port, LinuxGSM keeps listening there, and the monitor — which decides
        a server is up by `gs.port in <listening ports>` — then reports it permanently offline. A
        port really does change in three places at once, which is what the install flow and the
        Firewall page's "Open all ports" (sync-ports) do together. So this refuses rather than
        silently desyncing: a refusal names the right mechanism, a silent write hides it.
        """
        gs = get_game(server_id)
        new_port = (request.form.get("port") or "").strip()
        # Compared as TEXT. Parsing it first meant an unparseable value read as "unchanged" and
        # was silently ignored rather than refused — and it put a port through _int_or, the parser
        # that carries no range. Any submitted port that is not exactly the stored one is refused.
        if new_port and new_port != str(gs.port):
            # "Open all ports" is on the HOST's Firewall page, which takes Manage Remotes — this
            # route's MANAGE_SERVERS does not reach it, so the sentence says who can.
            return _form_err(
                "The port can't be changed here — it would only move the panel's record, leaving "
                "the game server and the firewall on the old port. Change it in the server's "
                "LinuxGSM config, then use 'Open all ports' on the host's Network tab (or ask "
                "someone who manages the host to).",
                "manage_servers")
        name = (request.form.get("name") or gs.name or "").strip() or gs.name
        game_display = (request.form.get("game_display") or gs.game_display or "").strip()
        _refused = _label_refusal(name, game_display)
        if _refused is not None:
            return _refused
        gs.name = name
        gs.game_display = game_display
        db.session.commit()
        log_action(current_user, "edit_server", target=gs.name, server=gs)
        return _form_ok(i18n.tr("Server '{name}' updated.", name=gs.name), "manage_servers")


def _uninstall_other_work(server_id, name):
    """Why the uninstall cannot go on beside other work on the server (a sentence), or None."""
    from panel.routes._shared import _backup_in_progress
    from panel.routes.addons import ADDON_BUSY, job_running
    if _r39a_wipe_running(server_id):
        return grs_or_wipe_sentence(server_id, name)
    if job_running(server_id):
        return ADDON_BUSY
    if _backup_in_progress(server_id):
        # Its tar would be killed and a failed-backup alert sent about a server being deleted. The
        # backup's own runs ask the other way round (_shared._R39A_BACKUP_HOLD_KINDS).
        return i18n.Sentence("'{name}' is being backed up. Try again once the backup has finished.", name=name)
    if UNINSTALL_EXCLUDES.intersection(r36j_route_jobs(server_id)):
        return i18n.Sentence("Another action on '{name}' is still running (a start or stop, a mods change or a "
                             "scheduled task run now). Try again once it has finished.", name=name)
    return None


def _claim_uninstall(server_id):
    """True, and the server is now held, unless an uninstall or an install of it is running."""
    with _install_lock:
        if server_id in _uninstalling or (
                server_id in _install_jobs and _install_jobs[server_id].get("status") == "running"):
            return False
        _uninstalling.add(server_id)
        return True


def _release_uninstall(server_id):
    """Drop the hold _claim_uninstall took."""
    with _install_lock:
        _uninstalling.discard(server_id)


def _r25b_uninstall_claimed(app, gs, remote, server_id, name):
    """_uninstall_claimed, unless step 1 found the account on the host and left it alone.

    Then the row goes and the host is untouched (see _R25B_FOUND_FRESH): an ordinary login passes
    every check _uninstall_claimed makes, and its delete is exactly what step 1 refused to do.
    """
    if _r25b_left_account(gs):
        return _remove_row_only(app, gs, remote, server_id, name, _R25B_LEFT_ACCOUNT_WHY)
    return _uninstall_claimed(app, gs, remote, server_id, name)


def _account_left_reply(remote, short_name, name, answer):
    """The uninstall's answer when `userdel` (its `answer`: out, err, rc) has not removed the account: the row stays."""
    out, err, rc = answer
    if rc == -1:        # no exit code: userdel runs as root and goes on by itself, so it did not fail
        return _index_reply(i18n.tr(
            "{host} has not said that the '{user}' account is removed: large game files take a while. '{name}' stays "
            "in the panel until then. Uninstall it again in a few minutes to finish.",
            host=remote.display_name, user=short_name, name=name), False, "warning", 409)
    _em = i18n.tr("Could not remove the '{user}' account on {host}, so '{name}' has been left in "
                  "place — nothing was deleted from the panel. {why}",
                  user=short_name, host=remote.display_name, name=name,
                  why=readable_reason(err or out or "userdel exited %d" % rc)[:200])
    return _index_reply(_em, False, "danger", 502)   # the host's userdel failed


# `userdel -r` deletes the game's files and its backups with the account: many minutes on a slow disk.
_USERDEL_TIMEOUT = 900


def _uninstall_claimed(app, gs, remote, server_id, name):
    """The host side of an uninstall and the row delete, with the server held."""
    short_name = gs.short_name
    selfname = gs.lgsm_name
    # Never stop, kill or `userdel -r -f` an account that is root on the host. Import used to
    # adopt any account a scan found (see privileged_accounts), including the host's own SSH
    # login, and a row made that way made this route delete the host's login account and its
    # home. _destroyable_user refuses only uid 0 and the panel's own account, and on a remote
    # host it is the only check there is. Asked of the host at the moment of the delete, so a
    # row imported before the import check existed is covered too.
    _priv = privileged_accounts(remote, [short_name])
    if _priv is None:
        return _index_reply(i18n.tr(
            "Couldn't check the '{user}' account on {host} — the host did not answer, and the panel "
            "only deletes an account it has confirmed is not an administrator or root account. "
            "Nothing was changed; try again when the host is reachable.",
            user=short_name, host=remote.display_name), False, "danger", 409)
    if short_name in _priv:
        return _remove_row_only(app, gs, remote, server_id, name, _priv[short_name])

    try:
        # Stop the game server and kill any lingering processes BEFORE deleting the user.
        # Otherwise userdel removes the user + home while the game process is still running —
        # leaving it orphaned under a now-deleted uid: not manageable from the panel, and still
        # eating CPU/RAM and holding its port. Graceful LinuxGSM stop first, then a hard kill of
        # anything left, then delete.
        _stop_game_processes(remote, short_name, selfname)

        # Close ALL of this server's firewall rules (multi-port games tag every
        # rule with the server name), then also the legacy single-port cleanup.
        fw_notes, fw_left = _close_game_firewall(remote, gs)

        # Remove LinuxGSM user and home.
        #
        # THE EXIT CODE DECIDES WHETHER THE ROW GOES. run_privileged RETURNS rc rather than
        # raising, and this used to feed it to log_action and nothing else — so a userdel that
        # FAILED still deleted the panel's row and still answered "Server 'x' uninstalled."
        # The account, its home and every game file stayed on the host, now with no row to
        # manage them from, the firewall rules already removed, and the next install of that
        # game colliding with the surviving user. The audit log was the only trace.
        #
        # userdel's codes, which is why this is not a bare `rc == 0`:
        #   0   removed
        #   6   no such user — already gone, so there is nothing to orphan and the row SHOULD go
        #   12  the account was removed but its home could not be — partial, worth saying out loud
        #   *   the account is still there; keeping the row is what lets the operator retry
        # Free this account's Steam crash-dump slot while its name still resolves. Steam has
        # ten of them per host and `userdel` leaves the directory behind, so without this each
        # uninstall permanently costs the host one slot — and at ten, SteamCMD stops working
        # for every server on it, installed or not.
        try:
            _sm.run_privileged(remote, "steam-dumps-sweep", [short_name], timeout=20)
        except Exception:
            _log.debug("uninstall: steam dumps sweep failed", exc_info=True)
        _remove_account_crontab(remote, short_name)
        out, err, rc = _sm.run_privileged(remote, "user-delete-force", [short_name],
                                          timeout=_USERDEL_TIMEOUT)
        _gone = rc in (0, 6, 12)
        log_action(current_user, "uninstall_server", target=gs.name, success=_gone, server=gs)
        if not _gone:
            return _account_left_reply(remote, short_name, name, (out, err, rc))
        if rc == 12:
            fw_notes.append(i18n.Sentence("The account was removed but its home directory could not "
                                          "be — check /home/{user} on the host.", user=short_name))

        # Its databases go with it, each dumped on the host first (routes/databases.py).
        fw_notes.extend(_dbr.drop_for_uninstall(remote, server_id))
        # Remove from DB
        db.session.delete(gs)
        db.session.commit()
        # Clean up this server's per-server backup schedule + status so nothing is orphaned
        # (and can't be inherited if SQLite reuses the row id for a future server).
        _forget_game_server(server_id)
        _notify_servers_changed(app)   # row disappears live on other sessions
        _m = _r15e_uninstalled(name, fw_notes)
        # A rule left open is not a clean uninstall: shown as a warning, not a green "done".
        return _index_reply(_m, True, "warning" if fw_left else "success", warn=fw_left)

    except Exception:
        _em = _log_and_generic("uninstall failed")
        # Rolled back first: a raise from the row delete's commit leaves the session refusing every
        # write (PendingRollbackError), so the failure row raised here and the reply never went out.
        db.session.rollback()
        log_action(current_user, "uninstall_server", target=name, success=False, server=gs)
        return _index_reply(_em, False, "danger", 500)


def _r15e_uninstalled(name, notes):
    """The uninstall's answer: each sentence translated whole, then joined.

    The firewall notes were appended to the sentence in English, so no catalog key matched it.
    """
    return " ".join(i18n.tr(s) for s in [i18n.Sentence("Server '{name}' uninstalled.", name=name)] + notes)


def _remove_row_only(app, gs, remote, server_id, name, why):
    """Uninstall a server whose account the panel won't act on: the ROW goes, the host is untouched.

    The account is root-capable (the row is the mistake, and the account is somebody's login), or
    its stored name is not a plain account name (privileged_accounts refuses it unasked). Keeping
    the row would leave a server nobody can remove.
    """
    detail, message = _row_only_texts(name, gs.short_name, remote, why)
    log_action(current_user, "uninstall_server", target=gs.name, server=gs, detail=detail)
    db.session.delete(gs)
    db.session.commit()
    _forget_game_server(server_id)
    _notify_servers_changed(app)
    return _index_reply(message, True, "warning", warn=True)


def _row_only_texts(name, short_name, remote, why):
    """(audit detail, operator message) for _remove_row_only.

    A stored account name that is not a plain account name is not repeated (it is exactly the text
    the panel refuses to handle, as _privileged_write_msg says), nor spoken of as an account that
    was kept: nothing on the host was even asked about.
    """
    if why == INVALID_ACCOUNT_NAME:
        return ("removed from the panel only — nothing on the host was touched: %s" % why,
                i18n.tr("'{name}' was removed from the panel. Its stored account name was not a plain "
                        "account name, so nothing on {host} was touched.",
                        name=name, host=remote.display_name))
    if why is _R25B_LEFT_ACCOUNT_WHY:
        # Not the generic text, written for an imported account that holds a LinuxGSM install: this
        # one the install found on the host and refused at step 1, so "remove its LinuxGSM files by
        # hand" pointed the operator at an account that may be somebody's login.
        return ("removed from the panel only — the account was left on the host: %s" % why,
                i18n.tr("'{name}' was removed from the panel. The '{user}' account on {host} was left as it is: "
                        "the panel found it already on the host and did not create it.",
                        name=name, user=short_name, host=remote.display_name))
    return ("removed from the panel only — the account was left on the host: %s" % why,
            i18n.tr("'{name}' was removed from the panel, but the '{user}' account on {host} was NOT "
                    "deleted or stopped: {why}. Remove its LinuxGSM files by hand if you meant to.",
                    name=name, user=short_name, host=remote.display_name, why=why))


def _index_reply(message, success, category, code=None, warn=False):
    """Answer an uninstall: JSON (with `code`, when given) for a fetch, else flash + the dashboard.

    `warn`: it succeeded, but left something the operator should look at (a firewall rule).
    """
    if _wants_json():
        body = jsonify({"success": success, "message": message, "warn": bool(warn)})
        return (body, code) if code else body
    flash(message, category)
    return redirect(url_for("index"))


def _remove_account_crontab(remote, short_name):
    """Remove a game account's crontab, just before the account itself is removed.

    `userdel -r` removes the home and the mail spool, not /var/spool/cron/crontabs/<name>. On the
    test host every uninstalled server's monitor and update lines stayed there, cron logged
    "ORPHAN (no passwd entry)" for them, and the file stayed owned by a uid the next useradd handed
    to a different account. Best-effort, like the dump sweep: no crontab at all is the common case
    (crontab exits 1 for it), and nothing here may stop the account removal that follows.
    """
    try:
        _sm.run_privileged(remote, "crontab-remove", [short_name], timeout=15, merge_stderr=False)
    except Exception:
        _log.debug("uninstall: crontab removal failed", exc_info=True)


def _stop_game_processes(remote, short_name, selfname):
    """Stop the game gracefully, then kill whatever the account still runs. Both best-effort."""
    try:
        # LinuxGSM's own save-and-quit, with its player warning and its players check set aside:
        # this runs inside the request, and a countdown of warnplayerstimer minutes held the
        # uninstall's request for up to an hour (or was cut off mid-countdown, and the kill below
        # took the server with no save).
        _lgp.stop_now(remote, short_name, selfname, timeout=60)
    except Exception:
        _log.debug("uninstall: graceful stop failed; force-killing next", exc_info=True)
    try:
        # An account that ran add-ons lingers (its user manager runs with nobody signed in): turn
        # that off and stop the manager first (its add-ons stop cleanly, within their own stop
        # timeout), or the manager and its containers outlive the kill and hold the account, and a
        # manager killed by it is left "failed". Next to nothing for every other account.
        _sm.run_privileged(remote, "addon-account-release", [short_name, "forget"], timeout=90,
                           merge_stderr=False)
    except Exception:
        _log.debug("uninstall: linger release failed", exc_info=True)
    try:
        _sm.run_privileged(remote, "user-kill-processes", [short_name], timeout=20,
                       merge_stderr=False)
        time.sleep(1)   # the `; sleep 1` that used to ride along inside the root shell
    except Exception:
        _log.debug("uninstall: pkill failed; proceeding to userdel", exc_info=True)


def _close_game_firewall(remote, gs):
    """Close every firewall rule this server holds. -> (notes for the success message, anything left).

    The notes are sentences, each translated whole by the caller (i18n.tr): the count is an
    i18n.Sentence, and the rules left are the firewall reader's own sentences.

    The note names every rule still there that carries the server's name or that the cleanup
    meant to take — one that would not go, a DENY or LIMIT or source-restricted rule it leaves on
    purpose, one on SSH's or the panel's port — and says so when the firewall could not be read.
    It used to count the deletes and nothing else, so a rule that stayed open read as a clean
    uninstall. It also names any rule with NO comment still on the server's own block — the
    Firewall page's rate limit is one, `ufw limit` writes no comment — except on a port another
    server still holds, which that server still needs. Named by the step that runs last, from its
    own last read, so a rule the legacy sweep takes is never named as left. Its own ports include
    every port a public allow tagged with its name was on — a Query port can sit outside the
    game's span — which the name cleanup hands on (`tagged`) when the sweep is the one to name.
    """
    count, left = 0, []
    try:
        own, sweep, held = _uninstall_port_plan(remote, gs)
        tagged = set()
        count, _, left = remote_ufw_close_by_name(remote, gs.short_name,
                                                  ports=None if sweep else own, held=held,
                                                  tagged=tagged)
        if sweep:
            legacy, _, legacy_left = remote_ufw_close_game_port(
                remote, gs.port, legacy=True, ports=sorted((set(own) | tagged) - held))
            count += legacy
            left = left + legacy_left
    except Exception:
        _log.debug("uninstall_server: the firewall cleanup failed", exc_info=True)
        left = left + [_sm.UFW_UNREAD_NOTE]
    notes = ([i18n.Sentence("{n} firewall rule(s) removed.", n=count)] if count > 0 else [])
    notes += [n for i, n in enumerate(left) if n not in left[:i]]
    return notes, bool(left)


def _uninstall_port_plan(remote, gs):
    """What an uninstall's firewall cleanup covers.

    -> (its own ports, whether the sweep runs, the ports another server holds).

    Its own ports are `gs`'s block — its port and the rest of its game's span — less every port
    another server on the host holds. The legacy sweep takes an UNTAGGED allow on the game port —
    what a panel that did not tag its rules yet left — only when no other server on the host has
    that port in its block: then the rule is at least as likely to be theirs. SSH and the panel's
    port are refused below it. The held ports are returned too: a tagged port outside the block
    is its own only when no other server holds it.
    """
    held = set(sibling_port_blocks(GameServer.query.filter_by(remote_id=remote.id).all(), gs))
    block = range(gs.port, gs.port + _port_span(gs.game_type)) if gs.port else ()
    return [p for p in block if p not in held], bool(gs.port) and gs.port not in held, held


def _forget_game_server(server_id):
    """Drop a removed server's backup schedule and every in-memory entry keyed by its id."""
    # FIRST, and outside the try below: the schedule removal writes config.json and can raise,
    # which used to skip everything after it. The row id is handed to the next server created, and
    # each of these would answer for it with THIS one's state — /install-status with its outcome,
    # /api/console with its backlog (a Steam login in an update's output), and the console poller
    # would tail its action log on the new server's host. The monitor also prunes them, a minute
    # later; the INSERT that takes the id does as well (models.py).
    forget_rows(server_ids=(server_id,))
    # Databases it still has were kept (removed from the panel only, or a drop that failed): listed on
    # the host's page with no server, never handed to the next server given this id.
    _dbr.orphan_rows(server_id)
    try:
        bk.remove_game_schedule(server_id)
    except Exception:
        _log.debug("uninstall: schedule cleanup failed", exc_info=True)


def _label_refusal(name, game_display):
    """Refuse a display label SAFE_LABEL_RE does not accept. -> the form answer, or None."""
    # One whole sentence per field: the field's name was spliced into a shared one.
    for _refusal, _value in (
            (i18n.Sentence("Name can't be empty, longer than 120 characters, or contain < > \" ' ` or "
                           "backslashes."), name),
            (i18n.Sentence("Game can't be empty, longer than 120 characters, or contain < > \" ' ` or "
                           "backslashes."), game_display)):
        if _value and not SAFE_LABEL_RE.match(_value):
            return _form_err(i18n.tr(_refusal), "manage_servers")
    return None
