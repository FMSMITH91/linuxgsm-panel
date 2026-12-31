"""Part 361 of the unit suite: LinuxGSM configs read as bash reads them, and commands that never end.

1. A password with a `$` is saved as typed, one already cut short is named on the Config tab (never shown), and
   references in other settings stay live. Every save here is sourced by a real bash.
2. A comment after a value and a value over several lines are read as bash reads them; a save keeps the comment
   and refuses what it would break; the console masks the real password. An unusual line separator ends no line.
3. A remote command that never stops printing ends at its limit; a long action that prints for hours does not.
4. A player count no server can have is unknown, and one unstorable number costs only its own sample.
5. A Modrinth install is refused when the Minecraft version was not read; a Project Zomboid Workshop save does
   not undo another save; a download from a host that vanished ends.

HOW IT RUNS. On part12's Flask app and database with its transport tripwire armed. The game account's shell is a
real bash in a temporary home; ssh and paramiko are stand-ins. Nothing leaves the process.
"""
import pathlib as _pl361
import shutil as _shutil361
import subprocess as _sp361  # nosec B404 - bash and sleep, fixed argv, on this part's own files
import sys
import tempfile as _tf361
import threading as _th361
import time as _time361
from types import SimpleNamespace as _NS361

from unit.part01 import check, eq
from unit.part10 import _Over
from unit.part12 import (P9_ADMIN, P9_HOST, _P9_TRIPPED, _p9, _p9_arm, _p9_audit, _p9_client, _p9_delete_server, _p9_json,
                         _p9_new_server, _p9_patch, _p9_patch_sm, _p9_restore_all)
from panel.core import i18n as _i18n361
from panel.core.clock import utcnow as _utcnow361
from panel.db.models import MetricSample as _MS361, RemoteServer as _RS361, db as _db361
from panel.ops import cfg_text as _ct361
from panel.ops.ssh_manager import _core as _core361, _drain as _drain361, cron as _cron361, files as _files361
from panel.routes import modrinth_plugins as _mdr361, server_files as _sf361, workshop as _wsc361
from panel.services import (console_secrets as _csec361, game_updates as _gu361, mc_packs as _mcp361,
                            modrinth as _mr361, monitoring as _mon361)

_trips361 = len(_P9_TRIPPED)
_TMP361 = _pl361.Path(_tf361.mkdtemp(prefix="p361_"))
# The real functions, as they are outside part12's tripwire.
_REAL361 = {n: getattr(_core361, n) for n in ("run_command", "shell_as_game_user", "is_local_server")}


# ── the game account's shell: a real bash in a temporary home ───────────────────────────────────
def _shell361(server, user, sh, timeout=30, selfname=None, scope=False, stdin_text=None):
    feed = stdin_text if isinstance(stdin_text, (bytes, str, type(None))) else b"".join(stdin_text)
    feed = feed.encode() if isinstance(feed, str) else feed
    p = _sp361.run(["bash", "-c", sh.replace("/home/", str(_TMP361) + "/")], input=feed or b"",  # nosec B603 B607
                   capture_output=True, timeout=30)
    return p.stdout.decode("utf-8", "replace").strip(), p.stderr.decode("utf-8", "replace"), p.returncode


def _cfgdir361(user):
    return _TMP361 / user / "lgsm" / "config-lgsm" / "csgoserver"


def _put361(user, **files):
    """The config files of `user`'s instance: instance=, common=, default=, secrets= texts."""
    names = {"default": "_default.cfg", "common": "common.cfg", "instance": "csgoserver.cfg",
             "secrets": "secrets-csgoserver.cfg"}
    d = _cfgdir361(user)
    d.mkdir(parents=True, exist_ok=True)
    for tag, name in names.items():
        (d / name).write_text(files.get(tag, ""), encoding="utf-8")


def _bash361(user, *keys):
    """What bash makes of `keys` once it has sourced the files as linuxgsm.sh does, or the reason it could not."""
    d = _cfgdir361(user)
    script = "".join('source "%s/%s" || exit 9; ' % (d, n) for n in ("_default.cfg", "common.cfg", "csgoserver.cfg",
                                                                    "secrets-csgoserver.cfg"))
    p = _sp361.run(["bash", "-c", script + "printf '%s\\0' " + " ".join('"$%s"' % k for k in keys)],  # nosec B603 B607
                   capture_output=True, timeout=30)
    return p.stdout.decode("utf-8", "surrogateescape").split("\0")[:-1] if not p.stderr else p.stderr.decode()


def _instance361(user):
    return (_cfgdir361(user) / "csgoserver.cfg").read_text(encoding="utf-8")


def _arm361():
    _p9_restore_all()
    _p9_arm(who="part361")
    _p9_patch_sm("shell_as_game_user", _shell361)
    _p9_patch(_sf361, "_write_refused", lambda *a, **k: None)
    _p9_patch(_sf361, "_read_refused", lambda *a, **k: None)


def _save361(client, sid, **settings):
    return _p9_json(client.post("/api/server/%d/config" % sid, json={"settings": settings}))


def _read361(client, sid):
    """(the settings by key, the whole reply) of the Config tab's read."""
    d = _p9_json(client.get("/api/server/%d/config" % sid))
    return {s["key"]: s["value"] for g in d.get("groups") or () for s in g["settings"]}, d


_DEFAULT361 = ('#### Game Server Settings ####\nport="27015"\nqueryport="27016"\nservername="LinuxGSM"\n'
               'adminpassword="CHANGE_ME"\nrconpassword="${adminpassword}"\nserverpassword=""\n'
               'startparameters="-port ${port}"\n')


# ── 1. a `$` in a password ──────────────────────────────────────────────────────────────────────
def _s361_dollar(c, sid, user):
    _put361(user, default=_DEFAULT361)
    typed = {"serverpassword": "$ecret123", "adminpassword": "Pa$word1${x}$(id)`id`\\\""}
    ok = _save361(c, sid, **typed).get("success")
    shown, _d = _read361(c, sid)
    eq("Config tab: a password with a $ reaches the game as typed, and the form shows what the game gets",
       (ok, _bash361(user, *typed), [shown.get(k) for k in typed]), (True, list(typed.values()), list(typed.values())))
    ok = _save361(c, sid, startparameters="-port ${port} -q $queryport", servername="Win $cash now").get("success")
    shown, _d = _read361(c, sid)
    eq("Config tab: ${port} and a $name some config sets stay live in other settings; a $word nothing sets is text",
       (ok, _bash361(user, "startparameters", "servername"), shown.get("servername")),
       (True, ["-port 27015 -q 27016", "Win $cash now"], "Win $cash now"))


def _s361_kept_ref(c, sid, user):
    _put361(user, default=_DEFAULT361, instance='adminpassword="hunter22"\nrconpassword="${adminpassword}"\n')
    ok = _save361(c, sid, rconpassword="${adminpassword}", servername="Renamed").get("success")
    eq("Config tab: an unchanged ${adminpassword} stays the reference it was",
       (ok, _bash361(user, "rconpassword", "servername"), 'rconpassword="${adminpassword}"' in _instance361(user)),
       (True, ["hunter22", "Renamed"], True))


def _s361_cut(c, sid, user):
    _put361(user, default=_DEFAULT361, instance='serverpassword="Pass$word1"\nrconpassword="$ecret"\n')
    shown, d = _read361(c, sid)
    eq("Config tab: passwords already saved with a live $ are named, and shown as the game gets them",
       (d.get("cut_secrets"), shown.get("serverpassword"), shown.get("rconpassword"),
        _bash361(user, "serverpassword", "rconpassword")), (["rconpassword", "serverpassword"], "Pass", "", ["Pass", ""]))
    ok = _save361(c, sid, serverpassword="Pass$word1").get("success")
    eq("Config tab: ...and typing the same password again puts it right",
       (ok, _bash361(user, "serverpassword"), _read361(c, sid)[1].get("cut_secrets")),
       (True, ["Pass$word1"], ["rconpassword"]))
    from panel.services import lgsm_cfg_form
    hidden = lgsm_cfg_form.form_view(_files361.lgsm_read_config(None, user, "csgoserver"),
                                     _NS361(is_superadmin=False, is_authenticated=True, groups=[], id=0))
    eq("Config tab: ...a viewer who may not see secrets is told nothing about them", hidden.get("cut_secrets"), [])
    _put361(user, default=_DEFAULT361, secrets='serverpassword="Pass$word1"\n')
    said = _save361(c, sid, serverpassword="Pass$word1")
    check("Config tab: ...one the secrets file cuts short is not answered Saved: the reply names that file",
          said.get("success") is False and "secrets-csgoserver.cfg" in said.get("message", ""), repr(said))


def _s361_page():
    root = _pl361.Path(_files361.__file__).resolve().parents[2]
    html = (root / "templates" / "server_files.html").read_text(encoding="utf-8")
    js = (root / "static" / "js" / "server_files.js").read_text(encoding="utf-8")
    text = html.split('id="cfg-cut-secrets"', 1)[-1].split("<span>", 1)[-1].split("</span>", 1)[0]
    eq("Config tab: the notice is on the page, filled with names only, and translated",
       ('id="cfg-cut-secrets-keys" data-no-i18n' in html, "(d.cut_secrets||[]).join(', ')" in js,
        [bool(_i18n361.catalog(lang).get(text)) for lang in ("es", "fr")]), (True, True, [True, True]))


# ── 2. comments, several lines, separators ──────────────────────────────────────────────────────
def _s361_comment(c, sid, user):
    _put361(user, default=_DEFAULT361, instance='serverpassword="MyPass77" # Minimum password length is 5.\n'
                                                "port='27030'  # main\n")
    shown, _d = _read361(c, sid)
    eq("Config tab: a comment after a value is not part of it",
       [shown.get("serverpassword"), shown.get("port")], _bash361(user, "serverpassword", "port"))
    ok = _save361(c, sid, serverpassword="MyPass88").get("success")
    eq("Config tab: ...and a save keeps the comment and changes the value the game reads",
       (ok, _bash361(user, "serverpassword"), _instance361(user).split("\n")[0]),
       (True, ["MyPass88"], 'serverpassword="MyPass88" # Minimum password length is 5.'))


def _s361_refused(c, sid, user):
    for what, text, key in (("a value over several lines", 'startparameters="-a \\\n-b\nport=1"\nservername="x"\n',
                             "startparameters"),
                            ("a second setting on the line", 'port="1"; queryport="2"\n', "port")):
        _put361(user, default=_DEFAULT361, instance=text)
        shown, _d = _read361(c, sid)
        got = [shown.get(k) for k in ("startparameters", "port", "queryport", "servername")]
        want = _bash361(user, "startparameters", "port", "queryport", "servername")
        want[0] = want[0] if what[2:7] == "value" else "-port ${port}"      # the form shows a reference as written
        eq("Config tab: %s is read as bash reads it" % what, got, want)
        said = _save361(c, sid, **{key: "9"})
        check("Config tab: ...a save that would break it is refused in words, with nothing changed",
              said.get("success") is False and key in said.get("message", "") and _instance361(user) == text, repr(said))
        ok = _save361(c, sid, serverpassword="abc12").get("success")
        eq("Config tab: ...and a save of another setting keeps it", (ok, _bash361(user, "serverpassword", key)[0],
                                                                     text in _instance361(user)), (True, "abc12", True))
    text = 'servername="My server\nport="27015"\nqueryport=\'x\n'
    _put361(user, default=_DEFAULT361, instance=text)
    said = _save361(c, sid, serverpassword="abc12")
    check("Config tab: a file with a quote that never closes is not written into",
          said.get("success") is False and _instance361(user) == text, repr(said))
    eq("Config tab: ...the audit row carries that reason",
       _p9_audit("edit_config").detail.endswith("Edit it in the raw editor — nothing has been changed."), True)


def _s361_separator(c, sid, user):
    for sep in ("\u2028", "\x85", "\x0c"):
        text = 'servername="a%sport=1"\nport="27040"\nadminpassword="b%sport=2"\n' % (sep, sep)
        _put361(user, default=_DEFAULT361, instance=text)
        shown, _d = _read361(c, sid)
        eq("Config tab: a value with %a in it is one setting, as for bash" % sep,
           [shown.get("servername"), shown.get("port")], _bash361(user, "servername", "port"))
    helps = _sf361._cmpc.parse_help('# Help\u2028evil="1"\nport="1"\n')
    eq("Config tab: ...and one in a comment of _default.cfg starts no setting", sorted(helps), ["port"])


def _s361_reader():
    """The reader against a real bash, over forms people and LinuxGSM write."""
    lines = ['a="x y" # c', "b='p$q' # c", "c=plain#not", 'd="q\\"w"\'e\'r', 'e="$(echo "n (1)")z"', "f=\\$x\\ y",
             'g="${none:-"it\'s"}"', "h=", 'i="tab\there"', "j=`echo k`", 'k="v"  ; l="w"', 'm="u"\r', 'n="one\\\ntwo"',
             'o="1\n2"', "p='#'", "q=\"a'b\"", 'r="$((1+2))"', 's=1 # x="2"', "t=$'e f'"]
    path = _TMP361 / "forms.cfg"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="")
    keys = "abcdefghiklmnopqs"
    p = _sp361.run(["bash", "-c", 'source "$1"; printf "%s\\0" ' + " ".join('"$%s"' % k for k in keys), "_",  # nosec B603 B607
                    str(path)], capture_output=True, text=True, timeout=30)
    want = dict(zip(keys, p.stdout.split("\0")))
    want.update(e='$(echo "n (1)")z', g='${none:-"it\'s"}', m="u")     # shown as written; a CR ends the line
    rows = {s.key: s for s in _ct361.read_settings("\n".join(lines) + "\n")}
    eq("cfg_text: every form is read as bash reads it", {k: rows[k].value for k in keys}, want)
    eq("cfg_text: only a setting alone on its line is one a save may replace",
       sorted(k for k, s in rows.items() if not s.plain), ["k", "l", "n", "o"])
    began = _time361.process_time()
    for hostile in ("a=${" * 60000, "a=${\n" * 60000, 'a="' * 100001, "a='\n" * 60001, "a=" + "$" * 200000, "a=`\n" * 60001):
        _ct361.read_settings(hostile)
    spent = _time361.process_time() - began
    check("cfg_text: a config made to be slow is read in time proportional to its size", spent < 20, "%.1f s" % spent)


def _s361_console():
    instance = ('serverpassword="MyPass77" # a comment\nrconpassword="first77\nsecond88"\n'
                'adminpassword="Short$gone"\n')
    texts = ["", "", "", instance, ""]
    vals = _csec361.secret_values(texts)
    shown = _csec361.mask_text("said MyPass77 then first77 / second88 and Short!", vals)
    eq("console: a password with a comment after it, over two lines, or cut short by bash is masked",
       shown, "said %s then %s / %s and %s!" % ((_csec361.MASK,) * 4))


# ── 3. a command that never stops printing ──────────────────────────────────────────────────────
class _Chan361:
    """An exec channel that prints `block` on every read, for `blocks` reads (None: for ever)."""

    def __init__(self, block, blocks=None):
        self.block, self.left, self.reads, self.closed = block, blocks, 0, 0

    def settimeout(self, _t):
        pass

    def recv_ready(self):
        return self.left is None or self.left > 0

    def recv(self, _n):
        self.reads += 1
        if self.reads > 300000:
            raise RuntimeError("read for ever")
        if self.left is not None:
            self.left -= 1
        return self.block

    def recv_stderr_ready(self):
        return False

    def recv_stderr(self, _n):
        return b""

    def exit_status_ready(self):
        return not self.recv_ready()

    def recv_exit_status(self):
        return 0

    def shutdown_write(self):
        pass

    def close(self):
        self.closed += 1


def _paramiko361(chan):
    """The real transport over `chan`, on a clock that moves one second each time it is asked."""
    clock = [0.0]

    def tick():
        clock[0] += 1
        return clock[0]
    client = _NS361(exec_command=lambda cmd, timeout=None: (_NS361(channel=chan), _NS361(channel=chan), None))
    for name, fn in _REAL361.items():
        _p9_patch(_core361, name, fn)
    _p9_patch(_core361, "get_connection", lambda server, **k: client)
    _p9_patch(_drain361, "time", _Over(_drain361.time, monotonic=tick, sleep=lambda _s: None))
    return clock


def _s361_endless(sid):
    chan = _Chan361(b"noise\n")
    clock = _paramiko361(chan)
    _p9_patch(_gu361, "busy_reason", lambda gs: "")
    with _p9.app_context():
        got = _gu361.check_server(_db361.session.get(_sf361.GameServer, sid))
    check("updates: a server whose check-update never stops printing gives the updates loop back at its limit",
          chan.closed == 1 and clock[0] < 130 and got is not None, repr((chan.reads, chan.closed, clock[0], got)))


def _s361_long(sid):
    with _p9.app_context():
        remote = _db361.session.get(_RS361, P9_HOST)
        chan = _Chan361(b"x" * 10, 64 * 9000)
        _p9_patch(_Chan361, "recv", lambda self, _n: (setattr(self, "left", self.left - 1), self.block)[1])
        clock = _paramiko361(chan)
        _out, _err, rc = _core361.run_as_game_user(remote, "p361", "update", timeout=1800, selfname="csgoserver")
        eq("transport: an update that keeps printing for hours past its timeout is not cut off (control)",
           (rc, clock[0] > 7200), (0, True))
        chan = _Chan361(b"x" * 65536)
        _p9_patch(_Chan361, "recv", _RECV361)
        clock = _paramiko361(chan)
        _out, err, rc = _core361.run_as_game_user(remote, "p361", "update", timeout=1800, selfname="csgoserver")
        check("transport: any command past the kept output AND its timeout is given up on, and says so",
              rc == -1 and "timed out" in err and chan.closed == 1 and 1800 < clock[0] < 1900, repr((rc, err, clock[0])))


_RECV361 = _Chan361.recv


# ── 4. an absurd player count ───────────────────────────────────────────────────────────────────
def _s361_count():
    srv = _NS361(id=93610, host="127.0.0.1", is_local=True)
    got = []
    _p9_patch(_core361, "_gamedig_host", lambda server: "127.0.0.1")
    for count in (2 ** 63, 12345678901234567890, 1000000, -1, 999999, 12):
        _p9_patch(_cron361, "_gamedig_reply", lambda *a, _c=count, **k: {"ok": True, "c": _c, "m": _c, "n": "n"})
        got.append(_cron361.player_slots(srv, "mcserver", game_type="mc", port=25565)[:2])
    eq("players: a count no server can have is unknown, and a real one is kept",
       got, [(None, None)] * 4 + [(999999, 999999), (12, 12)])


def _s361_history(sid, other):
    with _p9.app_context():
        now = _utcnow361()
        rows = [_MS361(server_id=other, ts=now, cpu=1, ram_mb=1, players=2 ** 63),
                _MS361(server_id=sid, ts=now, cpu=1, ram_mb=1, players=3)]
        _p9_patch(_mon361, "_sample_rows", lambda *a, **k: rows)
        _p9_patch(_mon361, "_query_host_metrics", lambda *a, **k: [])
        try:
            _mon361._record_metric_samples(_p9)
            why = ""
        except OverflowError as e:
            why = str(e)
            _db361.session.rollback()
        kept = [(_db361.session.query(_MS361).filter_by(server_id=i).count()) for i in (other, sid)]
        _db361.session.query(_MS361).filter(_MS361.server_id.in_((other, sid))).delete()
        _db361.session.commit()
    eq("usage history: one number that cannot be stored costs its own sample, not every server's", (why, kept), ("", [0, 1]))


# ── 5. mods and downloads ───────────────────────────────────────────────────────────────────────
def _s361_modrinth(c, sid):
    asked = []
    _p9_patch(_mr361, "resolve", lambda pid, version=None, kind="plugin": (asked.append(version), (None, _mr361.BAD_ID))[1])
    ask = lambda: _p9_json(c.post("/api/server/%d/plugins/install" % sid, json={"project_id": "abcdefgh"}))  # noqa: E731
    slow = (None, "Could not read that file — the host did not answer. Nothing has been changed.")
    _p9_patch_sm("read_file", lambda *a, **k: slow)
    _p9_patch_sm("shell_as_game_user", lambda *a, **k: ("", "timed out", -1))
    refused = ask().get("message")
    eq("plugins: an install is refused when the Minecraft version was not read, before anything is looked up",
       (refused, asked), (_mdr361.MDR_VERSION_UNREAD, []))
    _p9_patch_sm("read_file", lambda *a, **k: (None, "File not found"))
    _p9_patch_sm("shell_as_game_user", lambda *a, **k: (_mcp361._E, "", 0))
    ask()
    _p9_patch_sm("read_file", lambda *a, **k: slow)
    _p9_patch_sm("shell_as_game_user", lambda *a, **k: ('{"id": "1.21.4"}\n' + _mcp361._E, "", 0))
    ask()
    eq("plugins: ...a server with no version file still installs, and a version read from the jar is used",
       asked, [None, "1.21.4"])
    eq("plugins: ...the refusal is translated",
       [bool(_i18n361.catalog(lang).get(_mdr361.MDR_VERSION_UNREAD)) for lang in ("es", "fr")], [True, True])


def _s361_zomboid(c, sid):
    disk = {"ini": "PVP=true\nWorkshopItems=11\nMods=one\n"}
    _p9_patch_sm("read_file", lambda *a, **k: (disk["ini"], None))
    _p9_patch_sm("write_file", lambda s, u, rel, content, **k: (disk.update(ini=content), (True, "Saved"))[1])
    url = "/api/server/%d/workshop" % sid
    was = {"items": ["11"], "mods": ["one"]}
    first = c.post(url, json={"items": ["11", "22"], "mods": ["one"], "was": was})
    second = c.post(url, json={"items": ["11"], "mods": ["one", "two"], "was": was})
    eq("Workshop (Project Zomboid): a list loaded before another save does not undo it: 409, in words, nothing written",
       (first.status_code, second.status_code, _p9_json(second).get("message"), "WorkshopItems=11;22" in disk["ini"]),
       (200, 409, _wsc361.WSC_CHANGED, True))
    eq("Workshop (Project Zomboid): ...the sentence is translated, and a save with no `was` still works",
       ([bool(_i18n361.catalog(lang).get(_wsc361.WSC_CHANGED)) for lang in ("es", "fr")],
        c.post(url, json={"items": ["33"], "mods": []}).status_code), ([True, True], 200))


def _s361_zomboid_lock(c, sid):
    """A file editor save that arrives between the Workshop save's read and its write waits for the write."""
    disk, order, editor = {"ini": "PVP=true\nWorkshopItems=\nMods=\n"}, [], []
    done = _th361.Event()

    def other():
        r = _p9_client(P9_ADMIN).post("/api/server/%d/file" % sid, json={
            "path": "Zomboid/Server/pzserver.ini", "content": "PVP=false\nWorkshopItems=\nMods=\n"})
        order.append("editor %d" % r.status_code)
        done.set()

    def read(*_a, **_k):
        text = disk["ini"]
        if not editor:
            editor.append(_th361.Thread(target=other, daemon=True))
            editor[0].start()
            done.wait(1.5)
        return text, None
    _p9_patch_sm("read_file", read)
    save = lambda s, u, rel, content, **k: (disk.update(ini=content), (True, "Saved"))[1]  # noqa: E731
    _p9_patch_sm("write_file", save)
    _p9_patch(_sf361, "write_file", save)
    c.post("/api/server/%d/workshop" % sid, json={"items": ["11"], "mods": []})
    order.append("workshop")
    done.wait(20)
    eq("Workshop (Project Zomboid): a file editor save made during a Workshop save is not undone by it",
       (sorted(order), "PVP=false" in disk["ini"]), (["editor 200", "workshop"], True))


def _s361_downloads():
    srv = _RS361(name="p361", host="192.0.2.61", port=22, username="u", auth_method="tailscale", is_local=False)
    _p9_patch(_core361, "is_local_server", lambda s: False)
    _p9_patch(_core361, "_resolve_ts_host", lambda s: "192.0.2.61")
    argvs = [_cron361._backup_read_argv(srv, "p361", "b.tar.zst", "/home/p361/b.tar.zst"),
             _files361._ssh_download_argv(srv, "true")]
    eq("downloads: ssh gives up on a host that stops answering, for a backup and for a file",
       [("ServerAliveInterval=15" in a, "ServerAliveCountMax=4" in a) for a in argvs], [(True, True)] * 2)
    _p9_patch(_core361, "_REAP_GRACE", 0.3)
    for mod in (_cron361, _files361):       # the "ssh" below is this python, which part12's tripwire would refuse
        _p9_patch(mod, "subprocess", _sp361)
    ends = []
    for make in (lambda a: _cron361._stream_backup_argv(a, 4), lambda a: _files361._stream_argv(a, "f", 4)):
        seen = []
        # A reader that has sent its first block and then neither writes nor ends, SIGTERM included.
        code = ("import os,signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                "os.write(1, b'abcd%d' % os.getpid()); os.close(1); time.sleep(60)")
        argv = [sys.executable, "-c", code]
        gen = make(argv)
        began = _time361.monotonic()
        seen.append(next(gen))
        gen.close()
        ends.append((seen == [b"abcd"], _time361.monotonic() - began < 20))
    eq("downloads: a reader that does not end when its download does is ended", ends, [(True, True)] * 2)


def _run361():
    user, c = "p361cs", _p9_client(P9_ADMIN)
    sids = {"cs": _p9_new_server(P9_HOST, user, "csgo", 27361, name="p361-cs"),
            "mc": _p9_new_server(P9_HOST, "p361mc", "pmc", 25361, name="p361-mc"),
            "pz": _p9_new_server(P9_HOST, "p361pz", "pz", 16361, name="p361-pz")}
    steps = [(f, (c, sids["cs"], user)) for f in (_s361_dollar, _s361_kept_ref, _s361_cut, _s361_comment, _s361_refused,
                                                  _s361_separator)]
    steps += [(_s361_page, ()), (_s361_reader, ()), (_s361_console, ()), (_s361_endless, (sids["cs"],)),
              (_s361_long, (sids["cs"],)), (_s361_count, ()), (_s361_history, (sids["cs"], sids["mc"])),
              (_s361_modrinth, (c, sids["mc"])), (_s361_zomboid, (c, sids["pz"])), (_s361_zomboid_lock, (c, sids["pz"])),
              (_s361_downloads, ())]
    try:
        for fn, args in steps:
            _arm361()
            before = len(_P9_TRIPPED)
            try:
                fn(*args)
            except Exception as e:  # noqa: BLE001 - one step's crash is its own failure, not every later step's
                check("part361: %s ran to its end" % fn.__name__, False, "%s: %s" % (type(e).__name__, e))
            tripped = _P9_TRIPPED[before:]
            if tripped:
                check("part361: %s reached no real transport" % fn.__name__, False, repr(tripped))
    finally:
        _p9_restore_all()
        for sid in sids.values():
            _p9_delete_server(sid)
        _shutil361.rmtree(_TMP361, ignore_errors=True)


_run361()
eq("part361: nothing reached a real transport", len(_P9_TRIPPED), _trips361)
