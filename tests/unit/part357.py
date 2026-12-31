"""Part 357 of the unit suite: add-ons and the nightly window (updates put back whole, stopped add-ons left stopped).

1. A failed automatic update puts back the relay units with the record and unit, and BlueMap's older client file is
   still there; the rollback runs inside the add-on's job and the card says it was put back.
2. An add-on stopped on its card stays stopped: through a reboot, an update, and when Stop is pressed during one.
3. An update that changed nothing says so and never puts another update's older copies over what runs now.
4. An install whose image fails leaves nothing installed.
5. An expired catalog: B3's settings say why they wait; a country-database update keeps the image that runs.
6. The monthly country-database refresh asks a B3 again after a job of its ended.
7. The nightly window reads a server again after a failed read, and one item that raises does not end the pass.
8. A job whose audit row is refused is given back (add-ons, a database host's set-up, the games' check).
9. The ban audit follows a host whose event numbers restart, writes no row twice, and survives odd times.
10. A renewed certificate whose restart could not be started is asked for again, and said.
11. The privileged helper decodes a tool's odd bytes instead of failing the read.

The shells run under bash in a throwaway home with stand-ins for systemctl and podman. Nothing reaches a host.
"""
import hashlib as _hash357
import json as _json357
import os
import shutil as _shutil357
import socket as _so357
import subprocess as _sp357  # nosec B404 - bash over this part's own throwaway files
import sys as _sys357
import tempfile as _tf357
from types import SimpleNamespace as _NS357

from unit.part01 import check, eq, skip
from unit.part05 import _root
from unit.part12 import (P9_ADMIN, P9_HOST, _p9, _p9_arm, _p9_client, _p9_delete_server, _p9_drain, _p9_new_server, _p9_patch,
                         _p9_patch_sm, _p9_restore_all, _p9_threading, _P9Thread)
from unit.part322 import _F2b322, _H322, _host_helper322, _tree322
from panel.db.models import AuditLog as _Audit357, GameServer as _GS357, RemoteServer as _Remote357, db as _db357
from panel.ops import system_ops as _so_357
from panel.ops.ssh_manager import websites as _sw357
from panel.routes import _shared as _sh357, addons as _ra357, addons_change as _ch357, addons_geoip as _ag357
from panel.routes import databases as _dbr357, updates_game as _ug357, websites_domains as _wd357
from panel.routes import websites_guard as _wg357
from panel.services import addons as _ad357, addons_bluemap as _bm357, notifications as _nt357
from panel.services import tls_own as _tls357, updates as _u357, updates_auto as _ua357, website_disk as _wdk357

_TMP357 = _tf357.mkdtemp(prefix="lgsm-unit-357-")
_OLD357 = "localhost/p357-old:1"
_REAL357 = {"rollback": _ua357.rollback_addon, "guard_list": _sw357.guard_list}

# systemctl as a user manager keeps one unit: started only when every drop-in's condition holds, dead at once when
# the `dies` file's text is in the unit; each start is logged with the image and the relay ports it would use.
_SYSTEMCTL357 = r"""#!/bin/bash
r=%(root)s; u=%(home)s/.config/systemd/user
echo "$*" >> $r/systemctl.log
start() {
  case "$1" in lgsm-addon-b3.service|lgsm-addon-bluemap.service) ;; *) return ;; esac
  for c in $u/$1.d/*.conf; do
    [ -e "$c" ] || continue
    f=$(sed -n 's/^ConditionPathExists=!//p' "$c"); f=${f/\%%h/%(home)s}
    [ -e "$f" ] && return
  done
  unit=%(home)s/.config/containers/systemd/${1%%.service}.container
  echo active > $r/state
  [ -s $r/dies ] && grep -qF "$(cat $r/dies)" "$unit" && echo failed > $r/state
  echo "$(sed -n 's/^Image=//p' $unit) $(cat $u/*.socket 2>/dev/null | sed -n 's/^ListenStream=//p' | tr '\n' ' ')" >> $r/starts
}
case "$*" in
  *is-active*) cat $r/state ;;
  *NRestarts*) echo 0 ;;
  "--user start "*|"--user restart "*) start "$3" ;;
  "--user stop "*.service) echo inactive > $r/state ;;
esac
exit 0
"""
# podman: `podman.rc` is its answer for a pull or build. sleep: the settle's; runs the `hook` file once.
_PODMAN357 = """#!/bin/bash
echo "$*" >> %(root)s/podman.log
case "$1" in pull|build) exit $(cat %(root)s/podman.rc) ;; esac
exit 0
"""
_SLEEP357 = """#!/bin/bash
[ -e %(root)s/hook ] && mv %(root)s/hook %(root)s/hook.run && bash %(root)s/hook.run
exit 0
"""
_CURL357 = """#!/bin/bash
while [ $# -gt 0 ]; do [ "$1" = -o ] && { printf 'new jar' > "$2"; exit 0; }; shift; done
exit 1
"""


class _Box357:
    """One game account's home, with an add-on on its old image running, and the shells the panel sends run in it."""

    def __init__(self, name, user, addon="b3", installed=True, state="active"):
        self.root, self.user, self.addon = os.path.join(_TMP357, name), user, addon
        self.home = os.path.join(self.root, "home")
        self.dir = os.path.join(self.home, _ad357.HOME_DIR, addon)
        self.unit = os.path.join(self.home, _ad357.QUADLET_DIR, _ad357.unit_name(addon) + ".container")
        self.relay = os.path.join(self.home, _ad357.USER_UNIT_DIR, _ad357.unit_name(addon) + "-db.socket")
        self.bin = os.path.join(self.root, "bin")
        os.makedirs(self.bin)
        os.makedirs(self.home)
        for tool, text in (("systemctl", _SYSTEMCTL357), ("podman", _PODMAN357), ("sleep", _SLEEP357),
                           ("curl", _CURL357)):
            self.put(os.path.join(self.bin, tool), text % self.names() if "%(" in text else text)
            # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
            os.chmod(os.path.join(self.bin, tool), 0o700)  # nosec B103 - this part's own stub, its owner only
        self.put("dies", "")
        self.put("podman.rc", "0")
        self.put("state", state)
        self.bus = _so357.socket(_so357.AF_UNIX, _so357.SOCK_STREAM)
        self.bus.bind(os.path.join(self.root, "bus"))
        if installed:
            self.put(os.path.join(self.dir, "Data", "b3.ini"), "")
            self.put(self.meta_path(), _json357.dumps(self.record()))
            self.put(self.unit, "Image=%s\nNetwork=pasta:-T,3306:5001\n" % _OLD357)
            self.put(self.relay, "ListenStream=127.0.0.1:5001\n")

    def names(self):
        return {"root": self.root, "home": self.home}

    def meta_path(self):
        return os.path.join(self.dir, _ad357.META_FILE)

    @staticmethod
    def record():
        return {"image": _OLD357, "version": "old", "commit": "oldcommit", "database": "", "game_port": 28960,
                "geolocation": "off", "mc_version": "1.0"}

    def put(self, path, text):
        path = os.path.join(self.root, path)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)

    def get(self, path):
        try:
            with open(os.path.join(self.root, path), encoding="utf-8") as fh:
                return fh.read()
        except OSError:
            return ""

    def meta(self):
        return _json357.loads(self.get(self.meta_path()) or "{}")

    def here(self, sh):
        """`sh` as it runs in this home instead of the account's."""
        env = "export XDG_RUNTIME_DIR=%s HOME=%s; cd %s || exit 1; " % (self.root, self.home, self.home)
        return sh.replace(_ad357._ENV, env).replace("/home/%s/" % self.user, self.home + "/")

    def shell(self, server, user, sh, timeout=30, selfname=None, stdin_text=None):
        """ssh_manager.shell_as_game_user, answered here."""
        r = _sp357.run(["bash", "-c", self.here(sh)], capture_output=True, text=True, timeout=120,  # nosec B603 B607
                       input=stdin_text or "", env=dict(os.environ, PATH=self.bin + ":/usr/bin:/bin"), check=False)
        return r.stdout, r.stderr, r.returncode

    def now(self):
        """(state, the unit's image, its relay port in the unit, the port its relay listens on)."""
        unit = self.get(self.unit)
        return (self.get("state").strip(), unit.partition("Image=")[2].split("\n")[0],
                unit.partition("3306:")[2].split("\n")[0].split(",")[0],
                self.get(self.relay).partition("127.0.0.1:")[2].split("\n")[0])

    def close(self):
        self.bus.close()


def _new357():
    return _ad357.CATALOG["b3"]["image"]


def _arm357(gs, box):
    """The change's reads answered for `box`'s add-on (its record as it is on disk); its shells run there."""
    def read(server, addon_id):
        p = {"meta": box.meta(), "ports": [5002, 5003, 5004], "splice": True, "ids": (1000, 1000), "udp": [28960],
             "rcon_lines": "", "logdir": "main"}
        if addon_id == "bluemap":
            p["world"] = {"version": "1.1"}
        return p, "", ""
    _p9_patch(_ch357, "_read", read)
    _p9_patch(_ch357, "_db_of", lambda server, meta: (None, "192.0.2.9", 3306))
    _p9_patch(_ra357, "change_log_refusal", lambda server, p: "")
    _p9_patch(_sh357, "game_account_write_refusal", lambda *a, **k: None)
    _p9_patch(_ra357, "game_account_write_refusal", lambda *a, **k: None)
    _p9_patch(_ag357, "game_account_write_refusal", lambda *a, **k: None)
    _p9_patch(_sh357, "_reboot_holds", lambda server: False)
    _p9_patch(_ra357, "_reboot_holds", lambda server: False)
    _p9_patch_sm("shell_as_game_user", box.shell)
    alerts = []
    _p9_patch(_nt357, "notify", lambda *a, **k: alerts.append(a))
    with _ra357._JOBS_LOCK:
        _ra357._JOBS.clear()
    return alerts


def _job357(gs, addon="b3"):
    with _ra357._JOBS_LOCK:
        return dict(_ra357._JOBS.get((gs.id, addon)) or {})


def _last357(action):
    row = _Audit357.query.filter_by(action=action).order_by(_Audit357.id.desc()).first()
    return row.detail if row is not None else ""


# ── 1. A failed update is put back whole ──────────────────────────────────────────────────────────
def _s1_relays(gs):
    box = _Box357("relays", gs.short_name)
    alerts, held = _arm357(gs, box), []
    box.put("dies", "Image=" + _new357())

    def rollback(server, addon_id, run):
        held.append(_ra357.job_running(gs.id))
        return _REAL357["rollback"](server, addon_id, run)
    _p9_patch(_ua357, "rollback_addon", rollback)
    ok, why = _ua357.update_addon(_p9, gs, "b3", "automatic")
    starts = box.get("starts").splitlines()
    box.close()
    eq("add-on rollback (update_addon, bash): the update's version ran on new relay ports and died; the add-on is back "
       "on its record, its unit and the relays that unit names, and runs",
       (ok, box.now(), box.meta().get("image"), [s.split() for s in starts]),
       (False, ("active", _OLD357, "5001", "5001"), _OLD357,
        [[_new357(), "127.0.0.1:5002"], [_OLD357, "127.0.0.1:5001"]]))
    eq("add-on rollback: it runs inside the add-on's job, and the card then says it was put back, not that it was left "
       "stopped", (held, _job357(gs).get("why"), _job357(gs).get("running"), why),
       ([True], _ch357._PUT_BACK, False, _ch357._PUT_BACK))
    eq("add-on rollback: the history and the alert say it was put back",
       (_last357("addon_update"), "put back on what it ran before" in alerts[-1][2]),
       ("b3: put back on its previous version", True))
    check("add-on rollback: no copy of the update is left behind",
          not [n for n in os.listdir(box.dir) + os.listdir(os.path.dirname(box.unit)) if n.endswith(".prev")])


def _s1_good(gs):
    box = _Box357("good", gs.short_name)
    _arm357(gs, box)
    ok, _why = _ua357.update_addon(_p9, gs, "b3", "automatic")
    box.close()
    eq("add-on update (control: the new version stays up): it runs on the new image and relays, the old image is "
       "removed and no copy is left",
       (ok, box.now(), box.meta().get("image") == _new357(), "rmi " + _OLD357 in box.get("podman.log"),
        os.path.exists(os.path.join(box.dir, "units.prev"))),
       (True, ("active", _new357(), "5002", "5002"), True, True, False))


def _bluemap357(gs, name, dies):
    """Update BlueMap to a new image and Minecraft version: (the box, the client jars left, the old page left)."""
    box = _Box357(name, gs.short_name, "bluemap")
    _arm357(gs, box)
    box.put(os.path.join(box.dir, "data", "minecraft-client-1.0.jar"), "old jar")
    box.put(os.path.join(box.dir, "web", "index.html"), "old page")
    image = _ad357.CATALOG["bluemap"]["image"]
    box.put("dies", "Image=" + image if dies else "")
    # Mojang publishes SHA-1 for its client files; the panel compares with that.
    # nosemgrep: python.lang.security.insecure-hash-algorithms.insecure-hash-algorithm-sha1
    sha1 = _hash357.sha1(b"new jar", usedforsecurity=False).hexdigest()
    _p9_patch(_bm357, "client_download", lambda version: ("https://p357.example/client.jar", sha1, ""))
    _p9_patch(_ch357, "_unit_refusal", lambda *a: "")
    _p9_patch(_ch357, "_unit", lambda *a: ("Image=%s\n" % image, {}, "none", 8100))
    _ua357.update_addon(_p9, gs, "bluemap", "automatic")
    box.close()
    return (box.now()[:2], sorted(os.listdir(os.path.join(box.dir, "data"))),
            os.path.exists(os.path.join(box.dir, "web", "index.html")))


def _s1_bluemap(gs):
    image = _ad357.CATALOG["bluemap"]["image"]
    eq("BlueMap rollback (update_addon, bash): the client file the old unit names is still there when it is put back",
       _bluemap357(gs, "bm-dies", True),
       (("active", _OLD357), ["minecraft-client-1.0.jar", "minecraft-client-1.1.jar"], False))
    eq("BlueMap update (control: it stays up): the other version's client file goes, and the page with it",
       _bluemap357(gs, "bm-ok", False), (("active", image), ["minecraft-client-1.1.jar"], False))


# ── 2. Stopped stays stopped ──────────────────────────────────────────────────────────────────────
def _act357(gs, action):
    code = _p9_client(P9_ADMIN).post("/api/server/%d/addons/b3/%s" % (gs.id, action), json={}).status_code
    _p9_drain()
    return code


def _s2_stopped(gs):
    box = _Box357("stopped", gs.short_name)
    _arm357(gs, box)
    said = [_act357(gs, "stop")]
    boot = "systemctl --user start lgsm-addon-b3.service"
    box.shell(None, None, boot)
    after_boot = box.now()[0]
    ok, _why = _ua357.update_addon(_p9, gs, "b3", "automatic")
    nightly, box_image = box.now(), box.meta().get("image")
    said.append(_act357(gs, "update"))
    by_hand = box.now()[0]
    starts = box.get("starts")
    said.append(_act357(gs, "start"))
    started = box.now()[0]
    box.put("state", "inactive")
    box.shell(None, None, boot)
    box.close()
    eq("Stop (POST .../addons/b3/stop, bash): the add-on stays stopped when its host boots (the unit is started and its "
       "condition refuses it)", (said[0], after_boot), (200, "inactive"))
    eq("a stopped add-on, the automatic update: the new image, record, unit and relays are written, and it stays stopped",
       (ok, nightly, box_image == _new357()), (True, ("inactive", _new357(), "5002", "5002"), True))
    eq("a stopped add-on, the card's Update: it stays stopped too, never started on the way",
       (said[1], by_hand, starts), (202, "inactive", ""))
    eq("Start after that (control): it runs, and starts at the next boot again",
       (said[2], started, box.now()[0]), (202, "active", "active"))


def _s2_not_running(gs):
    """An add-on that is down without a Stop (one stopped before the mark existed): the window leaves it down."""
    box = _Box357("down", gs.short_name, state="inactive")
    _arm357(gs, box)
    ok, _why = _ua357.update_addon(_p9, gs, "b3", "automatic")
    down = (ok, box.now()[:2], box.get("starts"))
    box.put("state", "inactive")
    _act357(gs, "update")
    box.close()
    eq("automatic update of an add-on that was not running: updated, not started", down,
       (True, ("inactive", _new357()), ""))
    eq("...and the card's own Update of one that nobody stopped (control) starts it", box.now()[0], "active")


def _s2_stop_during(gs):
    box = _Box357("during", gs.short_name)
    alerts = _arm357(gs, box)
    box.put("hook", box.here(_ad357.action_sh("b3", "stop")))
    ok, why = _ua357.update_addon(_p9, gs, "b3", "automatic")
    box.close()
    eq("Stop pressed during an update's watch: the update is not failed, nothing is put back or started again",
       (ok, why, box.now()[:2], len(box.get("starts").splitlines()), alerts), (True, "", ("inactive", _new357()), 1, []))


# ── 3. An update that changed nothing ─────────────────────────────────────────────────────────────
def _s3_nothing(gs):
    box = _Box357("nothing", gs.short_name)
    alerts = _arm357(gs, box)
    # The copies an earlier update left: older than what runs now.
    box.put(box.meta_path() + ".prev", '{"image": "localhost/p357-older:0"}')
    box.put(box.unit + ".prev", "Image=localhost/p357-older:0\n")
    box.put("podman.rc", "1")
    ok, _why = _ua357.update_addon(_p9, gs, "b3", "automatic")
    box.close()
    eq("an update whose image can't be built (update_addon, bash): what runs is left alone, never replaced by an earlier "
       "update's older copies", (ok, box.now(), box.meta().get("image"), box.get("starts")),
       (False, ("active", _OLD357, "5001", "5001"), _OLD357, ""))
    eq("...and the history and the alert say nothing was changed, not that it could not be put back",
       (_last357("addon_update"), "Nothing of it was changed." in alerts[-1][2]), ("b3: nothing was changed", True))
    _p9_patch(_ch357, "_read", lambda server, addon_id: None)
    _ua357.update_addon(_p9, gs, "b3", "automatic")
    eq("an update that ended before its shell was sent (the host did not answer the read): the same words",
       _last357("addon_update"), "b3: nothing was changed")


# ── 4. An install that failed ─────────────────────────────────────────────────────────────────────
def _install357(gs, name, rc):
    box = _Box357(name, gs.short_name, installed=False, state="inactive")
    _arm357(gs, box)
    box.put("podman.rc", str(rc))
    for seam, answer in (("_plan_refusal", ""), ("_install_refusal", ""), ("_runtime", ""), ("_fetches", "")):
        _p9_patch(_ra357, seam, lambda *a, _said=answer: _said)
    _p9_patch(_ra357, "probe_answer", lambda *a: {})
    _p9_patch(_ra357, "_install_texts", lambda *a: ("rcon: p357\n", {}, "Image=new\n", {"lgsm-addon-b3-db.socket": "x\n"},
                                                    '{"image": "new"}\n', ()))
    why, _tail = _ra357._install_steps(gs, {"id": "b3", "ports": 1}, "p357")
    box.close()
    return bool(why), os.path.exists(box.meta_path()), os.path.exists(box.dir), os.path.exists(box.unit), box.now()[0]


def _s4_install(gs):
    eq("install (bash): with an image that can't be built nothing reads as installed, and the folder with the password "
       "in it is gone", _install357(gs, "inst-bad", 1), (True, False, False, False, "inactive"))
    eq("install (control): the record and the unit are there and it runs", _install357(gs, "inst-ok", 0),
       (False, True, True, True, "active"))


# ── 5. An expired catalog ─────────────────────────────────────────────────────────────────────────
def _s5_expired(gs):
    box = _Box357("expired", gs.short_name)
    _arm357(gs, box)
    choice = ("off", list(_ad357.B3_PLUGINS), False, False, None)
    before = _ch357._change_steps(gs, "b3", "p357", "settings", choice)[0]
    _p9_patch(_ad357, "PIN_SOURCES", {k: dict(v, expired=True) for k, v in _ad357.PIN_SOURCES.items()})
    after = _ch357._change_steps(gs, "b3", "p357", "settings", choice)[0]
    eq("Apply with another image installed: refused, by an expired catalog with its own reason (its image is not on the "
       "host)", (before, after, box.get("podman.log")), (_ch357._UPDATE_FIRST, _ch357._EXPIRED, ""))
    why, _tail = _ch357._change_steps(gs, "b3", "p357", "update")
    box.close()
    meta = box.meta()
    eq("an update under an expired catalog (a new month of the country database): it keeps the image that runs, builds "
       "none and removes none",
       (why, box.now()[:2], [meta.get(k) for k in ("image", "version", "commit")],
        [ln for ln in box.get("podman.log").splitlines() if ln.startswith(("build", "rmi"))]),
       ("", ("active", _OLD357), [_OLD357, "old", "oldcommit"], []))


# ── 6. The monthly refresh ────────────────────────────────────────────────────────────────────────
def _s6_geoip(gs):
    reads = []

    def step(server, path, month):
        reads.append(month)
        return "", True, len(reads) > 1
    _p9_patch(_ag357, "_step", step)
    _p9_patch(_ag357, "game_account_write_refusal", lambda *a, **k: None)
    _p9_patch(_ra357, "_install_steps", lambda *a: ("", ""))
    _p9_patch(_ra357, "_plan", lambda *a: {})
    from panel.db.models import row_birth
    first, again = _ag357.visit(gs, None, "2026-12"), _ag357.visit(gs, None, "2026-12")
    kept = len(reads)
    _ra357._install_worker(_p9, gs.id, row_birth(gs), ("b3", None, "offline"), "p357")
    after = _ag357.visit(gs, None, "2026-12")
    eq("country-database refresh: a server read once this month is not read again (control), until an install of B3 "
       "there ended: then its offline B3 is seen", (first, again, kept, after, len(reads)), (False, False, 1, True, 2))
    _ag357.forget(gs.id)


# ── 7. The nightly window ─────────────────────────────────────────────────────────────────────────
def _s7_unread(gs):
    updated, answers = [], [ConnectionError("p357"), ("", "", 255), ("", "", 0)]

    def shell(*a, **k):
        got = answers.pop(0)
        if isinstance(got, Exception):
            raise got
        return got
    _p9_patch_sm("shell_as_game_user", shell)
    _p9_patch(_sh357, "game_account_write_refusal", lambda *a, **k: None)
    _p9_patch(_ua357, "_due", lambda ref, remote, cfg, now: None if _ua357._DONE.get(ref) == "p357" else "p357")
    _p9_patch(_u357, "note_addons", lambda gs_id, found: None)
    _p9_patch(_u357, "addons_seen", lambda gs_id: {"b3": {"reason": "image"}})
    _p9_patch(_ua357, "_addon_once", lambda app, server, addon_id: updated.append(addon_id))
    _p9_patch(_ua357, "wanted", lambda *a: True)
    _ua357._DONE.pop("server:%d" % gs.id, None)
    _ua357._UNREAD.pop(gs.id, None)
    said = _Audit357.query.filter_by(action="update_skipped").count()
    for _ in range(4):
        _ua357._server_pass(_p9, gs.id, None)
    eq("nightly window: a server whose add-ons could not be read is read again at the next pass, and updated once read",
       (updated, len(answers)), (["b3"], 0))
    eq("nightly window: ...and the history says once that they could not be read",
       (_Audit357.query.filter_by(action="update_skipped").count() - said, "could not be read" in _last357("update_skipped")),
       (1, True))
    for ref in ("server:%d" % gs.id, "addon:%d:b3" % gs.id):
        _ua357._DONE.pop(ref, None)


def _s7_raises():
    seen = []

    def one(app, item_id, now):
        seen.append(item_id)
        if item_id == 1:
            raise RuntimeError("p357")
    _p9_patch(_ua357, "_site_ids", lambda: [1, 2])
    _p9_patch(_ua357, "_server_ids", lambda: [])
    _p9_patch(_ua357, "_site_pass", one)
    _p9_patch(_wdk357, "tick", lambda app: None)
    from panel.services import game_updates as _gu
    _p9_patch(_gu, "check_pass", lambda now: seen.append("checks"))
    try:
        _ua357.tick(_p9)
    except RuntimeError:
        seen.append("raised")
    eq("nightly window: an item that raises does not end the pass for the items after it", seen, [1, 2, "checks"])


def _s7_claimed(gs):
    _p9_patch(_sh357, "game_account_write_refusal", lambda *a, **k: None)
    _p9_patch(_sh357, "_reboot_holds", lambda server: False)
    with _ra357._JOBS_LOCK:
        _ra357._JOBS[(gs.id, "b3")] = {"running": True, "kind": "settings"}
    ok, _why = _ua357.update_addon(_p9, gs, "b3", "automatic")
    with _ra357._JOBS_LOCK:
        _ra357._JOBS.clear()
    eq("nightly window: an add-on the panel is changing already is skipped with a history row",
       (ok, _last357("update_skipped")),
       (False, "automatic: b3 not updated, the panel is doing something else to it; the next window tries again"))


# ── 8. A claim whose worker never started ─────────────────────────────────────────────────────────
def _posted357(path, body):
    try:
        return _p9_client(P9_ADMIN).post(path, json=body).status_code
    except RuntimeError:
        return 500


def _s8_claims(gs):
    def refused(*a, **k):
        raise RuntimeError("p357: the database takes no write")
    box = _Box357("claims", gs.short_name)
    _arm357(gs, box)
    _p9_patch(_ra357, "_install_choice", lambda server, addon_id: ((None, "off"), None))
    _p9_patch(_dbr357, "_host_row", lambda remote_id: None)
    _p9_patch(_ug357, "get_user_servers", lambda user: [_NS357(id=gs.id, installed=True, supports_update=True)])
    for mod in (_ra357, _ch357, _dbr357, _ug357):
        _p9_patch(mod, "log_action", refused)
    codes, left = [], []
    for path in ("install", "update"):
        codes.append(_posted357("/api/server/%d/addons/b3/%s" % (gs.id, path), {}))
        left.append(_ra357.job_running(gs.id))
    codes.append(_posted357("/api/remote/%d/databases/setup" % P9_HOST, {}))
    left.append(bool(_dbr357._SETUP.get(P9_HOST, {}).get("running")))
    codes.append(_posted357("/api/updates/games/check", {}))
    left.append(gs.id in _ug357._CHECKING)
    box.close()
    _dbr357._SETUP.pop(P9_HOST, None)
    _ug357._CHECKING.discard(gs.id)
    eq("a job whose audit row is refused (add-on install and update, a database host's set-up, the games' check): the "
       "request fails and the job is not left running", (codes, left), ([500] * 4, [False] * 4))


# ── 9. The ban audit ──────────────────────────────────────────────────────────────────────────────
def _event357(seq, at=1700000000):
    return "%d %s ban 198.51.100.%d lgsm-web-login nowhere.example.org\n" % (seq, at, seq)


def _bans357():
    return [r.target for r in _Audit357.query.filter(_Audit357.action == "website_ban", _Audit357.target.like("198.51.100.%"))
            .order_by(_Audit357.id)]


def _s9_restart(host):
    d = _tf357.mkdtemp(prefix="lgsm-unit-357-guard-", dir=_TMP357)
    seams, _proxy = _tree322(d, [], _F2b322())
    try:
        _p9_patch(_sw357, "_helper", _host_helper322)
        with open(_H322.WEB_GUARD_EVENTS, "w", encoding="ascii") as fh:
            fh.write("".join(_event357(n) for n in (1, 2, 3)))
        _wg357._set_cursor(host.id, 50)
        before = len(_bans357())
        _wg357.read(host)
        once = (_bans357()[before:], _wg357._cursor(host.id))
        _wg357.read(host)
        twice = len(_bans357()) - before
        with open(_H322.WEB_GUARD_EVENTS, "a", encoding="ascii") as fh:
            fh.write("a line cut sh\n")
        _H322._web_guard_event("ban", "198.51.100.4", "lgsm-web-login")
        spoilt = [e[0] for e in _H322._web_guard_events_read()]
    finally:
        seams.restore()
    eq("ban audit (read, the helper's own list): a host whose event numbers started again is audited from its first "
       "event, once", (once, twice), ((["198.51.100.1", "198.51.100.2", "198.51.100.3"], 3), 3))
    eq("helper (guard-events): a spoilt last line does not start the numbers again", spoilt, [1, 2, 3, 4])


def _s9_overlap(host):
    """A slow reading (asked after 50) that ends once a newer one has moved the cursor to 60; then odd numbers."""
    def answer(text, meanwhile=None):
        def guard_list(remote, after=0):
            if meanwhile is not None:
                _wg357._set_cursor(host.id, meanwhile)
            return True, _sw357.parse_guard_list(text)
        _p9_patch(_sw357, "guard_list", guard_list)
        before = len(_bans357())
        try:
            ok, entries = _wg357.read(host)
        except (ValueError, OverflowError) as e:      # a time datetime cannot hold: the check it fails names it
            return type(e).__name__
        return ok, len(_bans357()) - before, _wg357._cursor(host.id), len(entries)
    _wg357._set_cursor(host.id, 50)
    slow = answer("event=" + _event357(51) + "event=" + _event357(52) + "last=52\nentries=0\n", 60)
    eq("ban audit: a reading that ends after a newer one writes nothing twice and leaves the cursor where it is", slow,
       (True, 0, 60, 0))
    huge = "9" * 5000
    odd = answer("event=" + _event357(61, 253402300800) + "event=" + _event357(62) + "event=" + _event357(63, huge)
                 + "ban=198.51.100.9 lgsm-web-login 1 253402300800 nowhere.example.org\n"
                 "ban=198.51.100.8 lgsm-web-login 1 253402300799 nowhere.example.org\nlast=63\nentries=2\n")
    eq("ban audit: an event or a ban with a time past the year 9999 is recorded and listed all the same, once, and the "
       "cursor moves past it",
       (odd, "at a time that could not be read" in _last357("website_ban")), ((True, 3, 63, 2), True))
    old = answer("event=" + _event357(64) + "entries=0\n")
    eq("ban audit (control: a helper that prints no last number): its new events are recorded as before", old,
       (True, 1, 64, 0))
    _wg357._set_cursor(host.id, 0)


def _s9_certs():
    got = _sw357.parse_proxy_status("cert=a.example.org issuer=letsencrypt not_after=253402300800\n"
                                    "cert=b.example.org issuer=letsencrypt not_after=1800000000\n")["certs"]
    eq("certificate states: a date past the year 9999 is left out, the host's other domains keep theirs",
       sorted(got), ["b.example.org"])
    try:
        _wd357.apply_certs(_NS357(id=-1), {"certs": got})
        fine = True
    except (ValueError, OverflowError):
        fine = False
    check("certificate states: what is parsed can be saved", fine)


# ── 10. The renewed certificate ───────────────────────────────────────────────────────────────────
def _s10_renew():
    from datetime import datetime, timezone
    asked, alerts, installs = [], [], []
    leaf = _NS357(not_valid_after_utc=datetime(2027, 6, 1, tzinfo=timezone.utc))
    now_leaf = _NS357(not_valid_after_utc=datetime(2027, 1, 20, tzinfo=timezone.utc))
    _p9_patch(_tls357, "load_config", lambda: {"tls_cert_source": "letsencrypt", "tls_le_name": "panel.example.com"})
    _p9_patch(_tls357, "fetch_letsencrypt", lambda name: (b"", b"", ""))
    _p9_patch(_tls357, "check", lambda *a: _NS357(refusal="", chain=[leaf]))
    _p9_patch(_tls357, "current_chain", lambda: [leaf if installs else now_leaf])
    _p9_patch(_tls357, "install", lambda *a: installs.append(1))
    _p9_patch(_so_357, "restart_panel", lambda delay_seconds=2: (asked.append(1) or len(asked) > 2, ""))
    _p9_patch(_nt357, "notify", lambda *a, **k: alerts.append(a[0]))
    from panel.services import host_reboot
    _p9_patch(host_reboot, "panel_host_busy", lambda: None)
    saved = dict(_tls357._RENEW)
    _tls357._RENEW.update(at=0.0, waiting=False, alerted=0.0)
    day = 86400.0
    try:
        said = [_tls357.maybe_renew({"BOOT_TLS": True}, now=100 * day + n * 1800) for n in range(3)]
    finally:
        _tls357._RENEW.clear()
        _tls357._RENEW.update(saved)
    eq("Let's Encrypt refresh: a restart that could not be started is asked for again at the next ticks, the "
       "certificate installed once, and one alert sent",
       (said, len(asked), len(installs), alerts), (["renewed", "restart", "restart"], 3, 1, ["cert_expiring"]))


# ── 11. The helper's reads ────────────────────────────────────────────────────────────────────────
def _s11_bytes():
    tool = os.path.join(_TMP357, "crontab")
    with open(tool, "w", encoding="utf-8") as fh:
        fh.write("#!/bin/sh\nprintf '# caf\\351\\n0 5 * * * true\\n'\n")
    # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
    os.chmod(tool, 0o700)  # nosec B103 - this part's own stub, its owner only
    # In a process of its own, as sudo runs it: only the tool's path and the account check are stood in for.
    code = ("import importlib.machinery as m, importlib.util as u, sys; "
            "s = u.spec_from_loader('h', m.SourceFileLoader('h', sys.argv[1])); h = u.module_from_spec(s); "
            "s.loader.exec_module(h); h.resolve = lambda name: sys.argv[2]; h.validate = lambda verb, args: list(args); "
            "sys.exit(h.main(['panel-helper', 'crontab-list', 'p357']))")
    r = _sp357.run([_sys357.executable, "-B", "-c", code, os.path.join(_root, "tools", "panel-helper"), tool],  # nosec B603
                   capture_output=True, timeout=60, check=False, env=dict(os.environ, PYTHONIOENCODING="utf-8"))
    eq("helper (crontab-list): one byte that is not UTF-8 is shown as U+FFFD and the rest is read",
       (r.returncode, r.stdout.decode("utf-8", "replace")), (0, "# caf\ufffd\n0 5 * * * true\n"))


def _run357(fn, *a):
    """One section with its own patches."""
    _p9_arm(who="part357")
    for mod in (_ra357, _ch357):
        _p9_patch(mod, "threading", _p9_threading(_P9Thread))
    try:
        fn(*a)
    finally:
        _p9_restore_all()
        with _ra357._JOBS_LOCK:
            _ra357._JOBS.clear()


_sid357 = _p9_new_server(P9_HOST, "cod4p357", "cod4", 28960, name="p357-cod4")
try:
    with _p9.app_context():
        _gs357, _host357 = _db357.session.get(_GS357, _sid357), _db357.session.get(_Remote357, P9_HOST)
        if _shutil357.which("bash") is None:
            skip("add-on updates put back", "no bash on this machine")
        else:
            for _fn357 in (_s1_relays, _s1_good, _s1_bluemap, _s2_stopped, _s2_not_running, _s2_stop_during, _s3_nothing,
                           _s4_install, _s5_expired, _s8_claims):
                _run357(_fn357, _gs357)
        for _fn357 in (_s6_geoip, _s7_unread, _s7_claimed):
            _run357(_fn357, _gs357)
        for _fn357 in (_s7_raises, _s9_certs, _s10_renew, _s11_bytes):
            _run357(_fn357)
        for _fn357 in (_s9_restart, _s9_overlap):
            _run357(_fn357, _host357)
finally:
    _p9_delete_server(_sid357)
    _shutil357.rmtree(_TMP357, ignore_errors=True)
