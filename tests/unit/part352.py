"""Part 352 of the unit suite: alerts, the daily panel backup and what a debug report says of websites.

1. No database write lock is held while the panel waits on a network: the push sender, the monitor sweep
   and a domain's check each leave the database free for another writer during every send or lookup.
2. An alert no service took is tried once more, only where it is certain it was not taken, only to who may
   still have it, and never a third time; the debug report counts users' own devices.
3. A failed daily panel backup alerts once per streak and is a failed pass; one that is not due is neither.
4. A debug report built from log text naming hosted websites, their accounts, their customers and chat ids
   prints none of them; the bots' and a failed build's log lines do not hold them in the first place.
5. A host that dies right after a reboot is announced once its mute ends; Telegram linking reads past a full
   page of other messages; a backup is packed off the event loop; a crafted archive cannot take the memory.

HOW IT RUNS. On part12's Flask app and database with its transport tripwire armed; every send, lookup, probe
and journal read is a stand-in, and the timers are recorded and run by hand. Nothing leaves the process.
"""
import gzip as _gz352
import http.client as _hc352
import io as _io352
import json as _json352
import logging as _logging352
import os
import pathlib as _pathlib352
import shutil as _shutil352
import sqlite3 as _sq352
import tarfile as _tar352
import tempfile as _tf352
import time as _time352
import tracemalloc as _tm352
import urllib.error as _ue352
from types import SimpleNamespace as _NS352

from unit.part01 import check, eq
from unit.part12 import (P9_ADMIN, _P9_TRIPPED, _P9Thread, _p9, _p9_arm, _p9_client, _p9_drain, _p9_json, _p9_patch,
                         _p9_restore_all, _p9_threading)
from panel.core import runtime_stats as _rs352
from panel.core.panel_state import _monitor_state as _ms352, _reboot_awaiting as _ra352
from panel.db.models import (GameServer as _GS352, PushSubscription as _PS352, RemoteServer as _RS352, ServerTag as _T352,
                             User as _U352, Website as _W352, WebsiteDomain as _WD352, db as _db352)
from panel.db.website_models import WebsiteDnsRecord as _DR352
from panel.ops import backup as _bk352, debug_report as _dr352, system_ops as _so352
from panel.ops.debug_report import _src_journal as _sj352, notifications as _drn352
from panel.ops.ssh_manager import websites as _sw352
from panel.routes import _shared as _sh352, websites as _w352, websites_domains as _wdr352
from panel.security import auth as _auth352
from panel.services import (alert_retry as _ar352, monitoring as _mon352, notifications as _nt352, push_alerts as _pa352,
                            telegram_link as _tl352, website_txt as _txt352, webpush as _wp352)
from panel.services.bots import discord as _dc352, telegram as _tg352

_trips352 = len(_P9_TRIPPED)
_ROWS352 = []                   # (model, id) of every row made here
_TIMERS352 = []                 # (function, args) of the second attempts scheduled
_TOKEN352 = "123456:" + "TESTONLY" * 3        # a bot token of Telegram's shape (no real bot)
_HOST352 = "https://fcm.googleapis.com/fcm/send/p352-"


def _add352(row):
    _db352.session.add(row)
    _db352.session.commit()
    _ROWS352.append((type(row), row.id))
    return row.id


def _user352(name, device=True, **kw):
    """A superadmin, with one alert device unless `device` is False."""
    with _p9.app_context():
        kw = {"is_superadmin": True, "is_active": True, "display_name": name, **kw}
        uid = _add352(_U352(username=name, password_hash=os.urandom(8).hex(), **kw))
        if device:
            url = _HOST352 + name
            _add352(_PS352(user_id=uid, endpoint_hash=_pa352.endpoint_hash(url), endpoint=url, p256dh="cA", auth="cw"))
        return uid


def _free352():
    """Whether another connection could write to the database at this moment."""
    with _p9.app_context():
        path = _db352.engine.url.database
    con = _sq352.connect(path, timeout=0, isolation_level=None)
    try:
        con.execute("BEGIN IMMEDIATE")
        con.execute("ROLLBACK")
        return True
    except _sq352.OperationalError:
        return False
    finally:
        con.close()


class _Timer352:
    """threading.Timer that is recorded instead of started."""

    def __init__(self, delay, fn, args=()):
        self.call = (delay, fn, args)

    def start(self):
        """Record the call."""
        _TIMERS352.append(self.call)


def _fire352():
    """Run the scheduled second attempts, as their timers would; how many there were."""
    due, _TIMERS352[:] = list(_TIMERS352), []
    for _delay, fn, args in due:
        fn(*args)
    return len(due)


class _Service352:
    """webpush.send's stand-in: answers per device (a list is used up in order), noting whether the database was free."""

    def __init__(self, answers=None):
        self.answers, self.sent, self.free = dict(answers or {}), [], []

    def __call__(self, endpoint, p256dh, auth, payload, ttl, urgency="normal"):
        who = endpoint[len(_HOST352):]
        self.free.append(_free352())
        self.sent.append(who)
        got = self.answers.get(who, 201)
        return (got.pop(0) if isinstance(got, list) else got), "fcm"


def _push352(answers=None):
    """Stub the push service, run the sender inline and record the timers. -> the service."""
    svc = _Service352(answers)
    _TIMERS352[:] = []
    _p9_patch(_wp352, "send", svc)
    _p9_patch(_pa352, "threading", _p9_threading(_P9Thread))
    _p9_patch(_pa352, "_APP", [_p9])
    _p9_patch(_ar352, "threading", _NS352(Timer=_Timer352, Lock=_ar352.threading.Lock))
    _p9_patch(_nt352, "_queue_alert", lambda item: None)
    return svc


def _devices352(uid):
    with _p9.app_context():
        return [(r.last_success is not None) for r in _PS352.query.filter_by(user_id=uid)]


# ── 1. no write lock across a network call ───────────────────────────────────────────────────────
def _lock_push352():
    a, b = _user352("p352-gone"), _user352("p352-ok")
    c = _user352("p352-last")
    svc = _push352({"p352-gone": 410})
    _nt352.notify("backup_failed", "t", "b")
    with _p9.app_context():
        for uid in (a, b, c):
            _U352.query.filter_by(id=uid).first().set_ui_pref("push_events", ["backup_failed"])
        _db352.session.commit()
    _p9_drain()
    order = [w for w in svc.sent if w.startswith("p352-")]
    eq("alerts: while a push is sent, after another device's result, the database can still be written to by "
       "anything else in the panel", (order, set(svc.free)), (["p352-gone", "p352-ok", "p352-last"], {True}))
    eq("alerts: ...and the results are recorded once the batch is sent: a gone device removed, the others' time noted",
       (_devices352(a), _devices352(b), _devices352(c)), ([], [True], [True]))


def _lock_monitor352():
    with _p9.app_context():
        r1 = _add352(_RS352(name="p352-h1", host="192.0.2.51", username="u", auth_method="key", is_online=True))
        r2 = _add352(_RS352(name="p352-h2", host="192.0.2.52", username="u", auth_method="key", is_online=True))
        sid = _add352(_GS352(remote_id=r2, name="p352-srv", short_name="p352srv", game_type="gmod", port=27352,
                             status="online", installed=True))
        _add352(_T352(name="p352-tag", servers=[_db352.session.get(_GS352, sid)]))
    seen = []
    probes = {r1: {"reachable": False}, r2: {"reachable": True, "disk": None, "load_mem": None, "ports": set(),
                                             "restart_flagged": None}}
    _p9_patch(_mon352, "_probe_hosts", lambda remotes, flags=None: probes)
    _p9_patch(_mon352, "rows_still_held", lambda rows: [r for r in rows if r.id in (r1, r2)])
    _p9_patch(_mon352, "_check_host_load", lambda *a: None)
    _p9_patch(_mon352, "game_port_listening", lambda *a: False)
    _p9_patch(_mon352, "_lgsm_maintenance_running", lambda remote, gs: seen.append(_free352()) or False)
    _p9_patch(_mon352, "_lgsm_stopped_on_purpose", lambda remote, gs: seen.append(_free352()) or False)
    _p9_patch(_mon352.b3_events, "sweep", lambda servers: None)
    _p9_patch(_nt352, "notify", lambda *a, **k: None)
    _ms352["servers"][sid], _ms352["server_misses"][sid] = True, 1
    with _p9.app_context():
        _mon352._monitor_pass()
        _db352.session.remove()
        after = (_db352.session.get(_RS352, r1).is_online, _db352.session.get(_GS352, sid).status)
    eq("monitor: while a sweep asks a host over SSH about a server that went down, the database can be written to, "
       "though an earlier host's status changed", seen, [True, True])
    eq("monitor: ...and both statuses are stored when the sweep ends", after, (False, "offline"))


def _lock_domain352():
    with _p9.app_context():
        rid = _add352(_RS352(name="p352-web", host="127.0.0.1", username="u", auth_method="key", is_local=False))
        w = _W352(remote_id=rid, name="p352-site", kind="static", state="running", port=20352, account="ws920352")
        sid = _add352(w)
        _add352(_WD352(website_id=sid, domain="p352.example.org", is_primary=True, owner_proof="inherited"))
    seen = []

    def _dns(domain, remote):
        remote.public_ip = "198.51.100.52"      # what refresh_public_ip does when the address changed
        return "cdn", ["198.51.100.53"], []
    _p9_patch(_wdr352._dns, "check", _dns)
    _p9_patch(_wdr352._dns, "provider", lambda addrs: "")
    _p9_patch(_txt352, "lookup", lambda name: seen.append(_free352()) or [])
    _p9_patch(_w352, "reconcile_proxy", lambda remote: (True, ""))
    with _p9.app_context():
        _tl_site = _wdr352._own.site_value(_db352.session.get(_W352, sid))      # made with the row; never mid-check
    r = _p9_client(P9_ADMIN).post("/websites/%d/domains/check" % sid, json={"domain": "p352.example.org"},
                                  headers={"X-Requested-With": "XMLHttpRequest"})
    with _p9.app_context():
        row = _WD352.query.filter_by(website_id=sid).first()
        stored = (row.dns_state, _db352.session.get(_RS352, rid).public_ip)
    eq("domain check: the database can be written to while the ownership record is looked up, and the check's results "
       "are stored", (r.status_code, bool(_tl_site), seen, stored), (200, True, [True], ("cdn", "198.51.100.52")))


# ── 2. one bounded second attempt ────────────────────────────────────────────────────────────────
def _only352(*uids):
    """Send one alert to these users' devices alone."""
    with _p9.app_context():
        for u in _U352.query.filter(_U352.username.like("p352%")):
            u.set_ui_pref("push_events", ["backup_failed"] if u.id in uids else [])
        _db352.session.commit()
    _nt352.notify("backup_failed", "t", "b")
    _p9_drain()


def _retry_push352():
    a, b = _user352("p352-r1"), _user352("p352-r2")
    svc = _push352({"p352-r1": [_wp352.NOT_CONNECTED, 201]})
    _only352(a, b)
    first = list(svc.sent)
    delays = [t[0] for t in _TIMERS352]
    fired = _fire352()
    eq("alerts: a push whose service could not be connected to is sent once more, 30 seconds later, and only that one",
       (first, delays, fired, svc.sent[len(first):], _TIMERS352, _devices352(a)),
       (["p352-r1", "p352-r2"], [30.0], 1, ["p352-r1"], [], [True]))
    svc = _push352({"p352-r1": 429, "p352-r2": 503})
    _only352(a, b)
    _fire352()
    eq("alerts: ...as is one answered 429 or 503, and never a third time", (svc.sent, _fire352()),
       (["p352-r1", "p352-r2"] * 2, 0))
    svc = _push352({"p352-r1": 0, "p352-r2": 502})
    _only352(a, b)
    eq("alerts: a push that may have been taken (no answer, 502) is not sent again", (svc.sent, _TIMERS352),
       (["p352-r1", "p352-r2"], []))
    svc = _push352({"p352-r1": _wp352.NOT_CONNECTED, "p352-r2": _wp352.NOT_CONNECTED})
    _only352(a, b)
    with _p9.app_context():
        _db352.session.get(_U352, a).is_active = False
        _db352.session.commit()
    svc.sent.clear()
    _fire352()
    eq("alerts: the second attempt checks again who may be told: an account deactivated meanwhile gets nothing",
       svc.sent, ["p352-r2"])
    _push352({"p352-r2": _wp352.NOT_CONNECTED})
    _p9_patch(_ar352, "_waiting", [0])
    for _i in range(_ar352.WAITING_MAX + 3):
        _only352(b)
    eq("alerts: at most 20 batches wait for a second attempt", len(_TIMERS352), 20)


class _Conn352:
    """An HTTPS connection to a push service that fails where it is told to."""

    fail = ""

    def __init__(self, host):
        self.host = host

    def connect(self):
        """Refuse when told to."""
        if self.fail == "connect":
            raise ConnectionRefusedError("p352")

    def request(self, *a, **k):
        """Take the request."""

    def getresponse(self):
        """Never answer."""
        raise TimeoutError("p352")

    def close(self):
        """Nothing to close."""


def _retry_transport352():
    from unit.part218 import _browser218
    b = _browser218(3520)
    args = (b.sub["endpoint"], _wp352.b64url_decode(b.sub["keys"]["p256dh"]), b.auth, b"{}", 60)
    _p9_patch(_wp352, "_PushConnection", _Conn352)
    _Conn352.fail = "connect"
    refused = _wp352.send(*args)
    _Conn352.fail = ""
    eq("web push: a refused connection is told from an answer that never came", (refused, _wp352.send(*args)),
       ((-4, "fcm"), (0, "fcm")))


def _retry_channels352():
    _push352()
    calls, answers = [], {}

    def _open(req, timeout=0):
        name = "telegram" if "telegram" in req.full_url else "discord" if "discord" in req.full_url else "ntfy"
        calls.append(name)
        got = answers.get(name)
        if isinstance(got, Exception):
            raise got
        return _io352.BytesIO(b"{}")
    cfg = {"telegram": {"enabled": True, "token": "123456:" + "A" * 30, "chat_id": "1"},
           "discord": {"enabled": True, "webhook": "https://discord.com/api/webhooks/123456/" + "x" * 30},
           "ntfy": {"enabled": True, "server": "https://ntfy.example", "topic": "p352"}}
    _p9_patch(_nt352, "_cfg", lambda: cfg)
    resp = type("_R352", (), {"__enter__": lambda s: s, "__exit__": lambda s, *a: False, "getcode": lambda s: 200,
                              "read": lambda s, n=-1: b"{}"})
    _p9_patch(_nt352, "_OPENER", _NS352(open=lambda req, timeout=0: (_open(req), resp())[1]))

    def _http(code):
        return _ue352.HTTPError("https://x.example", code, "p352", _hc352.HTTPMessage(), None)
    answers.update(telegram=_http(429), discord=_ue352.URLError(ConnectionRefusedError("p352")), ntfy=TimeoutError("p352"))
    _nt352._deliver_alerts([("server_down", "t", "b")])
    first = list(calls)
    answers.clear()
    fired = _fire352()
    eq("alert channels: one that answered 429 or could not be connected to gets the message once more; one whose answer "
       "never came does not", (first, fired, calls[3:]), (["telegram", "discord", "ntfy"], 1, ["telegram", "discord"]))
    calls.clear()
    answers.update(telegram=_http(500), discord=_http(404))
    _nt352._deliver_alerts([("server_down", "t", "b")])
    eq("alert channels: a refusal is not tried again", (calls, _TIMERS352), (["telegram", "discord", "ntfy"], []))
    answers.update(telegram=_http(429), discord=_http(503), ntfy=_http(429))
    _nt352._deliver_alerts([("server_down", "t", "b")])
    _fire352()
    eq("alert channels: a second attempt that fails is the last", (len(calls), _fire352()), (9, 0))


def _retry_report352():
    a = _user352("p352-count")
    before = dict(_rs352.snapshot("notify"))
    _push352({"p352-count": [_wp352.NOT_CONNECTED, 201]})
    _only352(a)
    _fire352()
    after = _rs352.snapshot("notify")
    grew = {k: after[k] - before.get(k, 0) for k in after if k.startswith("push|") and after[k] != before.get(k, 0)}
    with _p9.app_context():
        text = "\n".join(_drn352.section_notifications(None).lines)
    eq("debug report: pushes to users' own devices are counted, a second attempt too",
       (grew, "- Users' own devices since start: push " in text),
       ({"push|unreachable": 1, "push|sent": 1, "push|retried": 1}, True))


# ── 3. the daily panel backup ────────────────────────────────────────────────────────────────────
def _daily352():
    alerts, result = [], {"r": (False, "The disk is full.")}
    dailies = []
    _p9_patch(_sh352.notifications, "notify", lambda key, title, body="", **k: alerts.append((key, body)))
    _p9_patch(_bk352, "create_backup", lambda kind="manual", **k: result["r"])
    _p9_patch(_bk352, "prune_backups", lambda *a, **k: 0)
    _p9_patch(_bk352, "list_backups", lambda: list(dailies))
    _bk352.daily_worked()

    def _pass():
        return _sh352._backup_ticker_pass(_p9, (("daily panel backup", _sh352._daily_panel_backup,
                                                 (_p9, _bk352.daily_backup_tick)),))
    failed = [_pass(), _pass()]
    _bk352._daily_failing[0] = 0        # the panel restarted
    failed.append(_pass())
    eq("daily panel backup: a failed one sends one 'A backup fails' alert with the reason, not one an hour, a panel "
       "restart included, and each pass counts as failed",
       (failed, [a[0] for a in alerts], "The disk is full." in (alerts or [("", "")])[0][1]), ([1, 1, 1], ["backup_failed"], True))
    result["r"] = (True, "n")
    ok = _pass()
    result["r"] = (False, "Again.")
    again = _pass()
    eq("daily panel backup: one that works ends the streak, so the next failure is alerted",
       (ok, again, len(alerts)), (0, 1, 2))
    dailies.append({"kind": "daily", "created": _time352.time(), "name": "x"})
    eq("daily panel backup: one that is not due is neither a failure nor an alert", (_pass(), len(alerts)), (0, 2))
    dailies.clear()

    def _raise(kind="manual", **k):
        raise NotADirectoryError("/secret/path")
    _bk352.daily_worked()
    _p9_patch(_bk352, "create_backup", _raise)
    eq("daily panel backup: one that stops on an error is alerted too, without the error's text",
       (_pass(), len(alerts), "/secret/path" in alerts[-1][1]), (1, 3, False))
    _bk352.daily_worked()


# ── 4. what the debug report says ────────────────────────────────────────────────────────────────
# One planted value per kind, each where the panel's log can print it.
_PLANTED352 = ("zephyrclinic", "quillbakery", "Orla Fennimore", "918273645", "564738291", "ws920999", "ws4242",
               "brambleshop", "hollowpine", "gone-site", "old-shelf")
_LINES352 = (
    "WARNING panel.ssh: web proxy apply refused: valid=no | detail=ambiguous site definition: https://www.zephyrclinic.example.org",
    "WARNING panel.ssh: web proxy apply refused: valid=no | detail=duplicate address gone-site.invalid in Caddyfile:12",
    "WARNING panel.ssh: website 7: the app's build failed: > zephyrclinic@1.0.0 build | GET https://registry.hollowpine.test/x - 404",
    "WARNING panel.ssh: page cache purge refused: brambleshop.example.net",
    "ERROR panel.web: site Quillbakery of ws920999 could not start; ws4242 is still stopped",
    "WARNING panel.web: could not tell Orla Fennimore",
    "WARNING panel.web: old-shelf.zephyrclinic.example.org answered from another address",
    "INFO panel.bots.telegram: telegram: ignoring a command from unauthorised chat 918273645",
    "INFO panel.bots.telegram: telegram: refused a command from user 564738291, who is not on the allowed list",
)
_KEPT352 = ("Caddyfile:12", "https://github.com/", "panel.services.push_alerts", "linuxgsm-panel.service", "exit status 243")


def _site_rows352():
    with _p9.app_context():
        rid = _add352(_RS352(name="p352-sites", host="192.0.2.58", username="u", auth_method="key"))
        sid = _add352(_W352(remote_id=rid, name="quillbakery", kind="static", state="running", port=20353, account="ws920999"))
        _add352(_WD352(website_id=sid, domain="shop.zephyrclinic.example.org", is_primary=True))
        _add352(_DR352(website_id=sid, domain="brambleshop.example.net", zone_name="example.net", name="brambleshop.example.net"))
    _user352("p352-orla", device=False, is_superadmin=False, display_name="Orla Fennimore")


def _logs352():
    """Put the planted lines where each section reads its text from."""
    stamp = "Dec 24 08:40:%02d box python3[77]: "
    keep = ["WARNING panel.updates: fetch of https://github.com/x/y failed (exit status 243)",
            "WARNING panel.services.push_alerts: push failed", "systemd: linuxgsm-panel.service: Started"]
    lines = [stamp % i + ln for i, ln in enumerate(list(_LINES352) + keep)]
    sections = ("errors_since_start", "updates", "journal_digest", "recent_log")
    _p9_patch(_dr352, "SECTIONS", tuple(s for s in _dr352.SECTIONS if s[0] in sections))
    _p9_patch(_sj352, "read", lambda max_lines=5000, timeout=10: {"source": "helper", "lines": list(lines), "why": None})
    _p9_patch(_so352, "_git", lambda args, timeout=45: ("", "", 1))
    _p9_patch(_so352, "panel_update_log", lambda *a, **k: {
        "exists": True, "finished": True, "exit_code": 1, "lines": ["[ERROR] " + ln for ln in _LINES352]})
    seen = {}
    for i, ln in enumerate(_LINES352):
        seen["WARNING|panel.web|" + ln.split(": ", 1)[1]] = i + 1
    real = _rs352.snapshot
    _p9_patch(_rs352, "snapshot", lambda group: dict(seen) if group == "errors" else real(group))


def _leaks352(parts):
    """(planted value, part) for each one a part of the report prints."""
    return sorted({(v, k) for v in _PLANTED352 for k, text in parts.items() if v.lower() in text.lower()})


def _report352():
    _site_rows352()
    _logs352()
    with _p9.app_context():
        got = _dr352.generate(app=_p9)
    parts = {k: v for k, v in got.items() if isinstance(v, str)}
    leaks = _leaks352(parts)
    report = parts.get("report", "")
    shown = [t for t in ("Recent log", "Errors in the journal", "Updates", "Errors since this process started")
             if t in report]
    check("debug report: a website's name, domain (one removed since too), account and project, a customer's name and a "
          "stranger's chat id in the log are in no section that prints log text, nor in the summary",
          not leaks and len(shown) == 4, repr((leaks, shown)))
    eq("debug report: ...and the lines still say what failed: files, units, modules, the panel's own sources stay",
       [k for k in _KEPT352 if k not in report], [])


class _Log352(_logging352.Handler):
    """Every message that reaches the 'panel' logger while it is attached."""

    def __init__(self):
        super().__init__(level=0)
        self.said = []

    def emit(self, record):
        """Keep the message."""
        self.said.append(record.getMessage())


def _logged352(run):
    h, lg = _Log352(), _logging352.getLogger("panel")
    level = lg.level
    lg.addHandler(h)
    lg.setLevel(_logging352.DEBUG)
    try:
        run()
    finally:
        lg.removeHandler(h)
        lg.setLevel(level)
    return h.said


def _sources352():
    replies = []
    _p9_patch(_tg352, "_tg_reply", lambda tok, chat, text: replies.append(text))
    _p9_patch(_tg352, "_tg_command_users", lambda: ["1"])

    def _msg(chat, user):
        return {"message": {"text": "/stop x", "chat": {"id": chat}, "from": {"id": user}}}
    said = _logged352(lambda: (_tg352._tg_route_update(_p9, _TOKEN352, "999", "B", _msg(918273645, 5)),
                               _tg352._tg_route_update(_p9, _TOKEN352, "999", "B", _msg(999, 564738291))))
    check("telegram bot: a refused command is logged without the chat's or the sender's id, and the sender is still told "
          "their own", len([s for s in said if s.startswith("telegram: ")]) == 2
          and not any("918273645" in s or "564738291" in s for s in said) and "564738291" in "".join(replies),
          repr((said, replies)))
    del replies[:]
    _p9_patch(_nt352, "_cfg", lambda: {"discord": {}})
    _p9_patch(_dc352, "_dc_gate_channel", lambda *a: "555")
    _p9_patch(_dc352, "_dc_reply", lambda _tok, _chan, text: replies.append(text))
    said = _logged352(lambda: _dc352._dc_on_message(_p9, "tok", "555", False, "!stop x", {"id": "665544332211009988"}))
    check("discord bot: a refused command is logged without the sender's id, and the sender is still told their own",
          len(said) == 1 and "665544332211009988" not in said[0] and "665544332211009988" in "".join(replies),
          repr((said, replies)))


def _build352():
    out = "\n".join(["> zephyrclinic@1.0.0 build", "npm error code E404", "npm error 404 https://registry.hollowpine.example/x",
                     "build_rc=1"])
    _p9_patch(_sw352, "_ids", lambda remote, site: ((1000, 1000), {}))
    _p9_patch(_sw352, "_as_site", lambda *a, **k: (False, out))
    _p9_patch(_sw352._ws(), "build_sh", lambda *a, **k: "true")
    res = []
    said = _logged352(lambda: res.append(_sw352.app_build(None, _NS352(id=7, account="ws7"))))
    text = "\n".join(said)
    check("website build: a failed one logs its exit status and npm's code, and none of the build's output",
          res == [(False, _sw352.BUILD_FAILED)] and "exit status 1, npm code E404" in text and "zephyrclinic" not in text
          and "hollowpine" not in text, repr((res, said)))


# ── 5. the smaller ones ──────────────────────────────────────────────────────────────────────────
def _reboot352():
    pages = []
    _p9_patch(_nt352, "notify", lambda key, *a, **k: pages.append(key))
    host = _NS352(id=935200, is_online=True, display_name="p352")
    now = _time352.time()

    def _sweeps(*answers):
        for up in answers:
            _mon352._record_host_reachability(host, up)
    try:
        _ms352["remotes"][host.id] = True
        _ra352[host.id] = {"sent": now - 100, "back": None}
        _sweeps(False, False, False)
        _ra352[host.id]["back"] = now
        _sweeps(True, True)
        quiet = list(pages)
        _sweeps(False, False, False)
        muted = list(pages)
        _ra352[host.id]["back"] = now - 301
        _sweeps(False, False)
        gone = list(pages)
        _sweeps(True)
    finally:
        for m in (_ms352["remotes"], _ms352["remote_misses"], _ra352):
            m.pop(host.id, None)
    eq("monitor: a host the panel rebooted that came back and died again is announced once the reboot's mute ends, once, "
       "then its return; the reboot itself pages nothing",
       (quiet, muted, gone, pages), ([], [], ["remote_unreachable"], ["remote_unreachable", "remote_recovered"]))


def _link352():
    uid = _user352("p352-link", device=False)
    box = [{"update_id": 100 + i, "message": {"text": "hi", "chat": {"id": 7, "type": "private"}}} for i in range(230)]
    asked = []

    def _updates(token, offset=None, timeout=25):
        asked.append(offset)
        return [u for u in box if offset is None or u["update_id"] >= offset][:100]
    _p9_patch(_tl352, "bot_token", lambda: _TOKEN352)
    _p9_patch(_tg352, "_tg_settings", lambda: (_TOKEN352, "", "off"))
    _p9_patch(_nt352, "telegram_get_updates", _updates)
    _p9_patch(_nt352, "send_telegram", lambda *a: (True, ""))
    _p9_patch(_pa352, "_put", lambda item: None)
    _tl352.reset()
    box.append({"update_id": 900, "message": {"text": "/start " + _tl352.new_code(uid), "chat": {"id": 8, "type": "private"}}})
    r = _p9_json(_p9_client(uid).post("/account/telegram/check"))
    eq("telegram link: a code sent after 230 other unread messages is found, one page after the other",
       (r.get("linked"), asked), (True, [None, 200, 300]))
    box[:] = [{"update_id": i, "message": {}} for i in range(100000)]
    asked.clear()
    with _p9.app_context():
        _tl352.check_pending(_p9)
    eq("telegram link: one check reads a bounded number of pages", len(asked), 21)


def _long_page352():
    body = _json352.dumps({"ok": True, "result": [{"update_id": i, "message": {"text": "\u00e9" * 4096}} for i in range(100)]})
    resp = type("_R352", (), {"__enter__": lambda s: s, "__exit__": lambda s, *a: False,
                              "read": lambda s, n=-1: body.encode()[:n]})
    _p9_patch(_nt352, "_OPENER", _NS352(open=lambda req, timeout=0: resp()))
    eq("telegram: a full page of the longest messages is read whole (it is over 2 MB as Telegram writes it)",
       (len(body) > 2_000_000, len(_nt352.telegram_get_updates(_TOKEN352, timeout=0) or [])), (True, 100))


def _packing352():
    from panel.core import cred_keyring as _kr352
    tmp = _tf352.mkdtemp(prefix="p352-")
    hops = []

    def _off(fn, *args):
        hops.append((fn.__name__, _kr352._depth[0]))
        return fn(*args)
    try:
        db = os.path.join(tmp, "live.db")
        con = _sq352.connect(db)
        con.execute("CREATE TABLE t (a)")
        con.commit()
        con.close()
        _p9_patch(_bk352, "DB_PATH", db)
        _p9_patch(_bk352, "BACKUP_DIR", _pathlib352.Path(tmp))
        _p9_patch(_auth352, "run_off_hub", _off)
        ok, name = _bk352.create_backup("manual", encrypt=False)
        path = os.path.join(tmp, str(name))
        eq("panel backup: compressing the archive is handed to a worker thread, with the key ring's lock given back",
           (ok, hops, os.path.getsize(path) > 0), (True, [("_pack_archive", 0)], True))
        del hops[:]
        refusal = _bk352.upload_refusal(path)
        eq("panel backup: reading it back as an upload is not refused for its shape, and SQLite's whole-file check is handed "
           "to a worker thread", (hops, "looks invalid" in str(refusal[0]) or "Could not read" in str(refusal[0])),
           ([("_integrity_rows", 0)], False))
        _bomb352(tmp)
    finally:
        _shutil352.rmtree(tmp, ignore_errors=True)


def _bomb352(tmp):
    """Archives of a few hundred KB whose one describing record says 200 MB."""
    size, got = 200 * 1024 * 1024, {}
    for kind in (_tar352.XHDTYPE, _tar352.GNUTYPE_LONGNAME):
        path = os.path.join(tmp, "crafted.tar.gz")
        head = _tar352.TarInfo("x")
        head.type, head.size = kind, size
        with _gz352.open(path, "wb", 1) as fh:
            fh.write(head.tobuf(_tar352.GNU_FORMAT))
            for _i in range(200):
                fh.write(bytes(1024 * 1024))
            fh.write(_tar352.TarInfo("panel.db").tobuf() + bytes(1024))
        _tm352.start()
        try:
            refusal = _bk352.upload_refusal(path)
            got[kind] = (str(refusal[0]), _tm352.get_traced_memory()[1] < 20 * 1024 * 1024)
        finally:
            _tm352.stop()
    eq("panel backup upload: an archive whose records would unpack to 200 MB is refused without reading them into memory",
       set(got.values()), {("Could not read the backup archive.", True)})


def _cleanup352():
    with _p9.app_context():
        _db352.session.rollback()
        for model, rid in reversed(_ROWS352):
            row = _db352.session.get(model, rid)
            if row is not None:
                _db352.session.delete(row)
        _db352.session.commit()


try:
    for _section352 in (_lock_push352, _lock_monitor352, _lock_domain352, _retry_push352, _retry_transport352,
                        _retry_channels352, _retry_report352, _daily352, _report352, _sources352, _build352, _reboot352, _link352,
                        _long_page352, _packing352):
        _p9_arm(who="part352")
        try:
            _section352()
        except Exception:  # noqa: BLE001 - one section's crash is its failure, and the others still run
            import traceback as _tb352
            check("part352: %s ran to its end" % _section352.__name__, False, _tb352.format_exc()[-1500:])
        finally:
            _p9_restore_all()
    check("part352: nothing tried to reach a host", len(_P9_TRIPPED) == _trips352, repr(_P9_TRIPPED[_trips352:]))
finally:
    _p9_restore_all()
    _cleanup352()
