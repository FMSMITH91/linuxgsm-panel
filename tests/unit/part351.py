"""Part 351 of the unit suite: page scripts and templates that acted on the wrong thing, or offered what is refused.

1. An answer that comes back after the page moved on (another folder, host, range or database) is not drawn as the
   new one's: one guard, window.stillOn, for every page.
2. The website file manager's uploads keep their folder; New file never replaces a file (the server refuses).
3. The add-website dialog follows one site; the settings tab keeps what is being typed; Copy says when it did not copy.
4. Controls the server refuses are not offered, and the ones someone may use are still there.
5. Buttons have names, log rows say their outcome, sorting and copying work from the keyboard.

HOW IT RUNS. The scripts run in node over the rendered pages (part301's harness) with a fetch whose answers are held
until the scenario gives them. Routes run on part12's app with its tripwire armed; nothing reaches a host.
"""
import json as _json351
import os
import re as _re351
from types import SimpleNamespace as _NS351

from flask import g as _g351

from unit.part01 import _root, check, eq
from unit.part12 import _P9_TRIPPED, P9_ADMIN, P9_GM, P9_GS, _p9, _p9_arm, _p9_client, _p9_patch, _p9_quiet_lookups, _p9_restore_all
from unit.part301 import _COMMON301, _node301, _page301
from panel.db.models import (Group as _Group351, RemoteServer as _Remote351, User as _User351, Website as _Site351,
                             WebsiteProxy as _Proxy351, db as _db351)
from panel.ops.ssh_manager import _core as _core351, firewall as _fw351, files as _files351, websites as _sw351
from panel.routes import databases as _dbr351, websites_files as _wfr351

_ROWS351 = []


class _Client351:
    """A signed-in client whose requests forget who the last one was (the app context here is shared by them all)."""

    def __init__(self, uid):
        self.c = _p9_client(uid)

    def __getattr__(self, verb):
        _g351.pop("_login_user", None)
        return getattr(self.c, verb)


def _src351(*parts):
    with open(os.path.join(_root, "panel", *parts), encoding="utf-8") as fh:
        return fh.read()


def _cut351(script, *heads):
    """The top-level statements of static/js/`script` that start with each of `heads`, up to their closing line."""
    text, out = "\n" + _src351("static", "js", script), []
    for head in heads:
        i = text.find("\n" + head)
        line = text.find("\n", i + 1)
        first = text[i + 1:line]
        ends = [text.find(e, i) + len(e) for e in ("\n}\n", "\n};\n") if text.find(e, i) > 0]
        one = _re351.search(r"\};?$", first) and first.count("{") == first.count("}")
        out.append("/* %s is gone */" % head if i < 0 else first if one else text[i + 1:min(ends)])
    return "\n".join(out) + "\n"


# The page's own guard, and a fetch whose answers wait for `reply(part of the address, answer)`: the first one still
# waiting for it. `nth` answers a later one first.
_HELD351 = _cut351("panel.js", "window.stillOn = ", "window.discardFirst = ") + r"""
  const held = [], toasts = [];
  window.toast = function (m, how) { toasts.push([m, how]); };
  const hold = function () {
    window.fetch = function (url, init) {
      const b = init && init.body;
      const h = {url: url, body: b && b.parts ? Object.fromEntries(b.parts) : typeof b === 'string' ? JSON.parse(b) : null};
      held.push(h);
      return new Promise(function (r) { h.give = function (d) {
        h.done = true; r({ok: true, status: 200, json: function () { return Promise.resolve(d); }}); }; });
    };
  };
  document.removeEventListener = function () {};
  // The harness's elements have no insertBefore.
  Object.getPrototypeOf(document.body).insertBefore = function (n, ref) {
    this.appendChild(n); this.children.pop();
    const i = ref ? this.children.indexOf(ref) : -1;
    this.children.splice(i < 0 ? this.children.length : i, 0, n); return n; };
  const settle = async function () { for (let i = 0; i < 12; i++) await tick(); };
  const waiting = function (part) { return held.filter(function (h) { return !h.done && h.url.indexOf(part) >= 0; }); };
  const reply = async function (part, d, nth) {
    const h = waiting(part)[nth || 0];
    if (!h) throw new Error('nothing waits for ' + part);
    h.give(d); await settle(); return h; };
  // The harness's selectors take one step and no list: the last step of each is looked up.
  const qall = document.querySelectorAll;
  document.querySelectorAll = function (s) {
    return s.split(',').reduce(function (a, x) { return a.concat(qall(x.trim().split(/\s+/).pop())); }, []); };
"""


def _run351(what, page, scripts, scenario, routes=None):
    """`scenario` over `page` with _HELD351 in front; a script that threw is reported as that, by name."""
    got = _node301(page, scripts, _HELD351 + scenario, routes=routes)
    ok = isinstance(got, dict) and "error" not in got
    check("part351 node: the %s harness ran" % what, ok, "" if ok else repr(got)[:900])
    return got if ok else {}


# ── 1. the website file manager ──────────────────────────────────────────────────────────────────
def _files_page():
    return _page301("website.html", P9_ADMIN, site=_NS351(id=7, name="shop", kind="php"), can_manage=True, can_files=True,
                    site_admin=True)


_SITE351 = {"success": True, "site": {"id": 7, "name": "shop", "kind": "php", "state": "running"}, "domains": []}
_FILES351 = _COMMON301 + ["website_site.js", "website_files.js"]
_OPEN351 = r"""
  await settle(); hold();
  const ls = function (p, names) { return {success: true, path: p, entries: (names || []).map(function (n) { return {name: n, kind: 'file', size: 1}; })}; };
  window.wsFilesGo('img'); await reply('/files/list', ls('img'));
"""


def _s1_uploads():
    got = _run351("upload", _files_page(), _FILES351, _OPEN351 + r"""
  $('wf-upload').files = [{name: 'a.png'}, {name: 'b.png'}, {name: 'c.png'}];
  window.wsFilesUpload(); await settle();
  window.wsFilesGo('css'); await reply('/files/list', ls('css'));
  await reply('/files/upload', {success: true});
  await reply('/files/upload', {success: false, exists: true, message: 'there'});
  await reply('/files/upload', {success: true});
  const msg = $('wf-msg').textContent;
  const seen = held.filter(function (h) { return h.url.indexOf('/files/upload') >= 0; }).map(function (h) { return h.body.path; });
  window.wsFilesReplace(); await settle();
  const again = waiting('/files/upload')[0].body;
  return {seen: seen, msg: msg, again: [again.path, again.overwrite]};
""", {"/api/websites/7": _SITE351})
    eq("Files: every file of an upload goes to the folder it was started in, though another folder was opened meanwhile",
       got.get("seen"), ["img", "img", "img"])
    eq("Files: 'Replace them' sends the file to the folder it was refused in, and the message names that folder",
       (got.get("again"), "img/b.png" in (got.get("msg") or "")), (["img", "1"], True))


def _s1_late_list():
    got = _run351("folder list", _files_page(), _FILES351, _OPEN351 + r"""
  window.wsFilesGo('slow'); window.wsFilesGo('css');
  await reply('/files/list', ls('css', ['site.css']), 1);
  await reply('/files/list', ls('slow', ['old.txt']), 0);
  const late = document.body.textContent;
  return {css: late.indexOf('site.css') >= 0, slow: late.indexOf('old.txt') >= 0};
""", {"/api/websites/7": _SITE351})
    eq("Files: a slow folder's list that arrives last is not drawn over the folder opened after it",
       (got.get("css"), got.get("slow")), (True, False))


_EDIT351 = _OPEN351 + r"""
  window.wsFilesEdit('img/note.txt'); await reply('/files/read', {success: true, content: 'x'});
"""


def _s1_open_file():
    got = _run351("open file", _files_page(), _FILES351, _EDIT351 + r"""
  const last = function () { return dialogs[dialogs.length - 1]; };
  window.wsFilesRename('img'); last().bodyNode.value = 'pics'; last().onConfirm(); await settle();
  await reply('/files/rename', {success: true});
  const named = $('wf-editing').textContent;
  window.wsFilesSave({preventDefault: function () {}}); await settle();
  const saved = waiting('/files/save')[0].body.path;
  await reply('/files/save', {success: true});
  window.wsFilesDelete('pics/note.txt'); last().onConfirm(); await settle();
  await reply('/files/delete', {success: true});
  return {named: named, saved: saved, open: !$('wf-editor').hidden};
""", {"/api/websites/7": _SITE351})
    eq("Files: the open file follows a rename of its folder, so Save writes the renamed file and not the old path",
       (got.get("named"), got.get("saved")), ("/pics/note.txt", "pics/note.txt"))
    eq("Files: deleting the open file closes it, so Save cannot bring it back", got.get("open"), False)


def _s1_new_file(st):
    """The route: a new file is a create that never replaces, answered as a refusal when the name is there."""
    made, taken = [], {"index.php"}

    def create(server, user, rel, name, kind, selfname=None):
        made.append((rel, name, kind))
        return (False, _files351.CREATE_EXISTS) if name in taken else (True, "created")

    def write(*a, **k):
        made.append("written over")
        return True, "saved"
    _p9_patch(_wfr351, "game_account_write_refusal", lambda *a, **k: None)
    _p9_patch(_files351, "create_path", create)
    _p9_patch(_files351, "write_file", write)
    c, url = _Client351(P9_ADMIN), "/websites/%d/files/mkdir" % st.site
    old = c.post(url, json={"path": "", "name": "index.php", "kind": "file"})
    new = c.post(url, json={"path": "", "name": "about.html", "kind": "file"})
    folder = c.post(url, json={"path": "", "name": "img"})
    eq("Files (route): a new file whose name is there is refused and nothing is written; a new name is made as a file",
       (old.status_code, (old.get_json() or {}).get("success"), (new.get_json() or {}).get("success"),
        [m[1:] for m in made[:2]]),
       (409, False, True, [("index.php", "file"), ("about.html", "file")]))
    eq("Files (route): a request with no kind still makes a folder (control)",
       ((folder.get_json() or {}).get("success"), made[2][1:]), (True, ("img", "folder")))
    got = _run351("new file", _files_page(), _FILES351, _OPEN351 + r"""
  window.wsFilesNew('file');
  const o = dialogs[dialogs.length - 1]; o.bodyNode.value = 'index.php'; o.onConfirm(); await settle();
  return {sent: held.filter(function (h) { return h.body; }).map(function (h) { return [h.url.split('/files/')[1], h.body]; })};
""", {"/api/websites/7": _SITE351})
    eq("Files: New file asks the server to make it (never a save, which would empty a file already there)",
       got.get("sent"), [["mkdir", {"path": "img", "name": "index.php", "kind": "file"}]])


# ── 2. the add dialog, the settings tab, the web proxy card ──────────────────────────────────────
_LIST351 = {"success": True, "sites": [], "missing": [], "php_versions": ["8.4"], "runtimes": {"node": ["22"]}, "customers": [],
            "hosts": [{"id": 1, "name": "one", "exposure": "public"}, {"id": 2, "name": "two", "exposure": "tunnel"}],
            "apps": [{"key": "wordpress", "name": "WordPress", "version": "6.8.3"}],
            "proxies": [{"host_id": h, "host_name": n, "installed": True, "version": "2.11.9", "exposure_mode": m,
                         "allow_cidrs": [], "allow_presets": [], "preset_info": {}}
                        for h, n, m in ((1, "one", "public"), (2, "two", "tunnel"))], "options": {}}
_ADD351 = r"""
  await settle(); hold();
  bootstrap.Modal.getOrCreateInstance = function () { return {show: function () {}}; };
  const m = $('ws-add-modal'), close = function () { const f = (m._on || {})['hidden.bs.modal']; if (f) f({type: 'hidden.bs.modal'}); };
  const create = async function (name, id) {
    window.wsOpenAdd(); await settle();
    $('ws-add-name').value = name; $('ws-add-domain').value = name + '.example.org';
    window.wsAddSubmit({preventDefault: function () {}}); await settle();
    const h = held.filter(function (x) { return !x.done && x.body && x.body.name === name; })[0];
    h.give({success: true, id: id}); await settle(); };
  const site = function (id, state) { return {success: true, site: {id: id, name: 's' + id, state: state}, domains: [],
    install: {state: state === 'running' ? 'done' : 'running', steps: []}}; };
"""


def _s2_add():
    page = _page301("websites.html", P9_ADMIN, can_add=True, site_admin=True)
    got = _run351("add dialog", page, _COMMON301 + ["secret_field.js", "websites.js", "websites_proxy.js"], _ADD351 + r"""
  await create('first', 11);
  close(); window.wsOpenAdd(); await settle();
  const back = [$('ws-progress-wrap').hidden, $('ws-add-form').hidden];
  await reply('/api/websites/11', site(11, 'running'));
  const over = $('ws-result').textContent.length > 0;
  close(); window.wsOpenAdd(); await settle();
  const fresh = [$('ws-progress-wrap').hidden, $('ws-add-form').hidden];
  return {back: back, over: over, fresh: fresh};
""", {"/api/websites": _LIST351})
    eq("Add a website: closed while it installs and opened again, the dialog shows that install, not an empty form over it",
       (got.get("back"), got.get("over")), ([False, True], True))
    eq("Add a website: once its end was seen, the next Add starts with the form (control)", got.get("fresh"), [True, False])
    late = _run351("add dialog, two sites", page, _COMMON301 + ["secret_field.js", "websites.js", "websites_proxy.js"], _ADD351 + r"""
  await create('first', 11);
  const first = waiting('/api/websites/11')[0];
  window.wsAddAgain(); await settle();
  await create('second', 12);
  first.give(site(11, 'running')); await settle();
  return {result: $('ws-result').textContent, waits: waiting('/api/websites/12').length};
""", {"/api/websites": _LIST351})
    eq("Add a website: the first site's late answer does not end the second one's progress",
       (late.get("result"), late.get("waits")), ("", 1))


def _s2_notes():
    """What putting a site online does is said for how visitors reach its host."""
    page = _page301("websites.html", P9_ADMIN, can_add=True, site_admin=True)
    got = _run351("online note", page, _COMMON301 + ["websites.js", "websites_proxy.js"], r"""
  await settle();
  const a = $('ws-add-online-help').textContent;
  $('ws-add-host-id').value = '2'; window.wsAddHost();
  return {one: a, two: $('ws-add-online-help').textContent, action: $('ws-add-host-id').getAttribute('data-action')};
""", {"/api/websites": _LIST351})
    site = _run351("site's online note", _files_page(), _COMMON301 + ["website_site.js"],
                   "await settle(); return {note: $('ws-offline-note').textContent};",
                   {"/api/websites/7": dict(_SITE351, exposure="tunnel")})
    eq("Put online: a tunnel host's text says no port is opened, on the add dialog (which follows the host picked) and "
       "on the site's page; a public host's says 80 and 443 open to the internet",
       ("opens ports 80 and 443 to the internet" in (got.get("one") or ""), "opens no port" in (got.get("two") or ""),
        got.get("action"), "opens no port" in (site.get("note") or "")), (True, True, "wsAddHost", True))


def _s2_settings():
    base = {"id": 7, "name": "shop", "kind": "php", "state": "running", "enabled": True, "limits": {"memory_mb": 256},
            "access_log": False, "customer_note": "old"}
    got = _run351("settings", _files_page(), _COMMON301 + ["website_site.js"], r"""
  await settle(); hold();
  const S = %s;
  $('wset-note').value = 'typing';
  WS.siteAct('restart', {}, 'wset-msg'); await reply('/websites/7/restart', {success: true});
  S.site.access_log = true;
  await reply('/api/websites/7', S);
  const kept = [$('wset-note').value, $('wset-log').checked];
  window.wsSettingsSave({preventDefault: function () {}}); await settle();
  $('wset-note').value = 'typing more';
  const sent = waiting('/settings')[0].body.customer_note;
  await reply('/settings', {success: true}); S.site.customer_note = 'typing';
  await reply('/api/websites/7', S);
  const during = $('wset-note').value;
  $('wset-note').value = 'typing'; S.site.customer_note = 'by another';
  WS.siteAct('restart', {}, 'wset-msg'); await reply('/websites/7/restart', {success: true}); await reply('/api/websites/7', S);
  return {kept: kept, sent: sent, during: during, after: $('wset-note').value};
""" % _json351.dumps(dict(_SITE351, site=base)), {"/api/websites/7": dict(_SITE351, site=base)})
    eq("Website settings: a field being typed in is kept when the page reads the site again; an untouched one follows it",
       got.get("kept"), ["typing", True])
    eq("Website settings: what is typed while the save runs is kept, and once saved a field follows the site again",
       (got.get("sent"), got.get("during"), got.get("after")), ("typing", "typing more", "by another"))


def _s2_proxy():
    page = _page301("websites.html", P9_ADMIN, can_add=True, site_admin=True)
    scn = r"""
  await settle(); hold();
  $('wp-host').value = '1'; window.wsProxyHost();
  window.wsExposure('restricted');
  if ($('wp-custom')) $('wp-custom').value = '198.51.100.0/24';
  document.body.querySelectorAll('textarea').forEach(function (t) { if (/cidr|allow/.test(t.id)) t.value = '198.51.100.0/24'; });
  window.wsSaveExposure({preventDefault: function () {}}); await settle();
  if (%s) { $('wp-host').value = '2'; window.wsProxyHost(); }
  await reply('/websites/proxy/settings', {success: true, message: 'Saved.', proxy: {exposure_mode: 'restricted', allow_cidrs: ['198.51.100.0/24']}});
  const here = $('wp-msg').textContent;
  $('wp-host').value = '2'; window.wsProxyHost();
  const two = ['public', 'restricted', 'tunnel'].filter(function (k) { return $('wp-mode-' + k).checked; });
  $('wp-host').value = '1'; window.wsProxyHost();
  const one = ['public', 'restricted', 'tunnel'].filter(function (k) { return $('wp-mode-' + k).checked; });
  return {here: here, one: one, two: two, toasts: toasts};
"""
    scripts = _COMMON301 + ["websites.js", "websites_proxy.js"]
    away = _run351("proxy, host changed", page, scripts, scn % "true", {"/api/websites": _LIST351})
    stay = _run351("proxy, same host", page, scripts, scn % "false", {"/api/websites": _LIST351})
    eq("Web proxy card: a save's answer after another host was picked updates the host it was sent for, leaves the other "
       "host's card alone and is said with the host's name",
       (away.get("one"), away.get("two"), away.get("here"), away.get("toasts")),
       (["restricted"], ["tunnel"], "", [["one: Saved.", "success"]]))
    eq("Web proxy card: on the same host the answer is drawn in the card (control)",
       (stay.get("one"), stay.get("here"), stay.get("toasts")), (["restricted"], "Saved.", []))


# ── 3. host dialogs, configs, history, databases, Copy ───────────────────────────────────────────
_HOSTS351 = ('<div id="box"></div><button data-remote-id="1" data-remote-name="one"></button>'
             '<button data-remote-id="2" data-remote-name="two"></button>')
_DIALOG351 = r"""
  const _da = function () { return ''; }, escapeHtml = String, tfHtml = window.tf, _mrStepUp = function (go) { go(); };
  const showModal = function (title, body) { const old = $('ts-modal'); if (old) old.remove();
    const d = document.createElement('div'); d.id = 'ts-modal'; $('box').appendChild(d); d.textContent = body; };
  const setModalBody = function (b) { const d = $('ts-modal'); if (d) d.textContent = b; };
  const renderTailscaleStatus = function (id, name) { setModalBody('form of ' + name); };
""" + _cut351("manage_remotes.js", "function checkTailscale(", "function migrateToTailscale(", "function _migrateToTailscale(",
              "function closePort22(", "function _closePort22(", "function _mrSameDialog(", "function _mrHostName(",
              "function _mrElsewhere(")


def _s3_hosts():
    got = _run351("host dialogs", _HOSTS351, [], _DIALOG351 + r"""
  hold();
  checkTailscale(1, 'one'); checkTailscale(2, 'two');
  await reply('/api/remote/2/', {success: true}); await reply('/api/remote/1/', {success: true});
  const shown = $('ts-modal').textContent;
  migrateToTailscale(1); closePort22(2);
  const asks = dialogs.map(function (d) { return d.bodyText; });
  dialogs[0].onConfirm(); showModal('', 'dialog of two');
  await reply('/api/remote/1/tailscale-migrate', {success: true, message: 'Migrated.'});
  const left = $('ts-modal').textContent;
  dialogs[1].onConfirm(); await reply('/api/remote/2/close-port-22', {success: true, message: 'Closed.'});
  return {shown: shown, asks: asks, left: left, toasts: toasts, here: $('ts-modal').textContent};
""")
    eq("Hosts: a slow host's Tailscale answer is not drawn in another host's dialog", got.get("shown"), "form of two")
    asks = got.get("asks") or ["", ""]
    eq("Hosts: the confirmations to switch a host to Tailscale SSH and to close its public SSH name the host",
       ("Switch one to use" in asks[0], "from UFW on two?" in asks[1]), (True, True))
    eq("Hosts: a migration that ends under another dialog leaves it alone and is said with its host's name",
       (got.get("left"), got.get("toasts")), ("dialog of two", [["one: Migrated.", "success"]]))
    check("Hosts: an answer whose dialog is still open is drawn in it (control)", "Closed." in (got.get("here") or ""), repr(got))


_CFG351 = ('<form id="cfg-form"><div id="cfg-groups"><div><input data-key="maxplayers" data-orig="8" value="8"></div>'
           '<div><input data-key="port" data-orig="1" value="1"></div></div></form><span id="cfg-save-msg"></span>'
           '<input data-alert-key="discordwebhook" data-orig="a" value="a">'
           '<input type="checkbox" data-alert-toggle="discordalert" data-orig="off">')


def _s3_config():
    got = _run351("config save", _CFG351, [], "  const serverId = 3, refreshRawConfig = function () {}, alertsMsg = function () {};\n"
                  + _cut351("server_files.js", "function saveConfig(", "function saveAlerts(") + r"""
  hold();
  const f = function (sel) { return document.body.querySelector(sel); };
  const players = f('[data-key="maxplayers"]'), hook = f('[data-alert-key="discordwebhook"]'), on = f('[data-alert-toggle="discordalert"]');
  players.value = '16'; saveConfig({preventDefault: function () {}}); players.value = '32';
  await reply('/config', {success: true});
  saveConfig({preventDefault: function () {}});
  const again = held[1] ? held[1].body : null;
  hook.value = 'b'; on.checked = true; saveAlerts(); hook.value = 'c'; on.checked = false;
  await reply('/alerts', {success: true});
  saveAlerts();
  const alerts = waiting('/alerts')[0];
  return {again: again, alerts: alerts ? alerts.body : null, port: f('[data-key="port"]').getAttribute('data-orig')};
""")
    eq("Game config: a field changed while the save ran is still unsaved, so the next Save sends it",
       (got.get("again"), got.get("port")), ({"settings": {"maxplayers": "32"}}, "1"))
    eq("Alerts: a field changed while the save ran is still unsaved, so the next Save sends it",
       got.get("alerts"), {"values": {"discordwebhook": "c", "discordalert": "off"}})


def _s3_history():
    got = _run351("history", '<div id="hh-card"></div>', [], r"""
  let _hch_range = '24h'; const REMOTE_ID = 4, drawn = [];
  const _hch_showEmpty = function () {}, _histOlder = function () {}, _hch_drawHost = function (h) { drawn.push(h[0]); };
""" + _cut351("remote_history.js", "window.loadHostHistory = ") + r"""
  hold();
  window.loadHostHistory(); _hch_range = '7d'; window.loadHostHistory();
  await reply('range=7d', {host: ['week']}); await reply('range=24h', {host: ['day']});
  return {drawn: drawn};
""")
    eq("Host history: the last range's late answer is not drawn under the range now chosen", got.get("drawn"), ["week"])
    sd = _src351("static", "js", "server_detail.js")
    i = sd.find("window.loadHistory = ")
    got = _run351("server history", '<div id="box"></div>', [], r"""
  let _histRange = '24h'; const SERVER_ID = 4, serverId = 4, drawn = [];
""" + "".join("  const %s = function () {};\n" % n for n in sorted(set(_re351.findall(r"\b(_\w+|chart\w*)\(", sd[i:sd.find("\n};\n", i)]))))
                  + _cut351("server_detail.js", "window.loadHistory = ").replace("function(d){", "function(d){ d = seen(d);", 1) + r"""
  function seen(d) { return new Proxy(d, {get: function (o, k) { if (k === 'server') drawn.push(o.name); return o[k]; }}); }
  hold();
  window.loadHistory(); _histRange = '7d'; window.loadHistory();
  await reply('range=7d', {name: 'week', server: [], host: []}); await reply('range=24h', {name: 'day', server: [], host: []});
  return {drawn: Array.from(new Set(drawn))};
""")
    eq("Server history: the last range's late answer is not drawn under the range now chosen", got.get("drawn"), ["week"])


_DBM351 = ('<div id="dbm-modal"><h5 id="dbm-title"></h5><div id="dbm-msg"></div><button data-dbm-tab="conn"></button>'
           '<div data-dbm-pane="conn"><div id="dbm-conn"></div></div><textarea id="dbm-sql"></textarea><div id="dbm-sql-out"></div></div>')


def _s3_databases():
    got = _run351("databases", _DBM351, ["secret_field.js", "databases_manager.js"], r"""
  hold();
  const copied = []; window.copyText = function (v) { copied.push(v); };
  window.dbmOpen(3, 4, 'gs3_a', '127.0.0.1', 3306); $('dbm-sql-out').textContent = 'rows of a';
  window.dbmReveal(); window.dbmCopy('password'); await settle();
  window.dbmOpen(3, 5, 'gs3_b', '127.0.0.1', 3306); await settle();
  const cleared = $('dbm-sql-out').textContent;
  while (waiting('/databases/4/reveal').length) await reply('/databases/4/reveal', {success: true, password: 'made-up-A'});
  const other = $('dbm-conn').textContent.indexOf('made-up-A') >= 0, copiedOther = copied.slice();
  window.dbmReveal(); await settle();
  if (waiting('/databases/5/reveal').length) await reply('/databases/5/reveal', {success: true, password: 'made-up-B'});
  return {cleared: cleared, other: other, copied: copiedOther, own: $('dbm-conn').textContent.indexOf('made-up-B') >= 0};
""")
    eq("Databases: a password asked for one database is neither shown nor copied once another is open, whose own is; the "
       "last database's rows are gone",
       (got.get("other"), got.get("copied"), got.get("own"), got.get("cleared")), (False, [], True, ""))


def _s3_copy():
    scn = _cut351("panel.js", "window.copyText = ") + r"""
  const said = []; window.cursorFlash = function (m) { said.push(m); };
  const one = async function (clip, exec) {
    said.length = 0; toasts.length = 0;
    window.navigator = clip === null ? {} : {clipboard: {writeText: function () { return clip ? Promise.resolve() : Promise.reject(new Error('no')); }}};
    document.execCommand = function () { if (exec === 'throws') throw new Error('no'); return exec; };
    window.copyText('v', 'Password copied'); await settle();
    return [said.slice(), toasts.map(function (t) { return t[1]; })]; };
  // Where the hidden box is when the browser copies: a dialog takes the focus back from anything outside it.
  let where = null; const dlg = document.createElement('div'); dlg.className = 'modal show'; dlg.id = 'dlg'; document.body.appendChild(dlg);
  document.execCommand = function () { where = document.querySelector('textarea').parentNode.id; return true; };
  window.navigator = {}; window.copyText('v', 'x'); dlg.remove(); await settle();
  return {where: where, clip: await one(true, false), fallback: await one(null, true), refused: await one(false, false), throws: await one(null, 'throws')};
"""
    got = _run351("copy", '<div id="box"></div>', [], "  document.createElement = (function (make) { return function (t) { const e = make(t); "
                  "e.select = function () {}; return e; }; })(document.createElement);\n" + scn)
    ok, no = [["✓ Password copied"], []], [[], ["danger"]]
    eq("Copy: with a dialog open, the text is copied from inside it", got.pop("where", None), "dlg")
    eq("Copy: it says copied only when the browser copied; refused, it says so", got,
       {"clip": ok, "fallback": ok, "refused": no, "throws": no})


# ── 4. what is offered to whom ───────────────────────────────────────────────────────────────────
def _user351(tag, perms, customer=False, hosts=(), servers=(), sites=()):
    """A non-superadmin in one group. -> (user id, group id)."""
    from panel.db.models import GameServer as _GS351
    g = _Group351(name="p351-" + tag, description="", is_default=False, is_customer=customer)
    g.set_permissions(list(perms))
    _db351.session.add(g)
    g.servers.extend(_db351.session.get(_Remote351, h) for h in hosts)
    g.game_servers.extend(_db351.session.get(_GS351, s) for s in servers)
    g.websites.extend(_db351.session.get(_Site351, s) for s in sites)
    u = _User351(username="p351-" + tag, password_hash=os.urandom(8).hex(), display_name=tag, is_superadmin=False, is_active=True)
    u.groups.append(g)
    _db351.session.add_all([g, u])
    _db351.session.commit()
    _ROWS351.extend([(_User351, u.id), (_Group351, g.id)])
    return u.id, g.id


def _rows351():
    out = _NS351()
    for n, (name, local) in enumerate((("p351-panel", True), ("p351-far", False))):
        r = _Remote351(name=name, host="198.51.100.%d" % (150 + n), port=22, username="u", is_local=local,
                       auth_method="local" if local else "key", auth_credential="")
        _db351.session.add(r)
        _db351.session.commit()
        _ROWS351.append((_Remote351, r.id))
        setattr(out, "local" if local else "far", r.id)
    for part, name in (("site", "p351-seen"), ("other", "p351-other")):
        s = _Site351(remote_id=out.far, name=name, kind="static", state="running")
        _db351.session.add(s)
        _db351.session.flush()
        s.account, s.port = "ws%d" % s.id, 20000 + s.id % 900
        _db351.session.commit()
        setattr(out, part, s.id)
        _ROWS351.insert(0, (_Site351, s.id))
    row = _Proxy351(remote_id=out.far)
    row.exposure_mode = "tunnel"
    _db351.session.add(row)
    _db351.session.commit()
    _ROWS351.insert(0, (_Proxy351, row.id))
    return out


def _text351(resp):
    return resp.get_data(as_text=True)


def _s4_files_page(st):
    del st
    who = {"manage": ("manage_servers",), "mods": ("manage_servers", "update_server"), "alert": ("manage_servers", "view_console")}
    got = {}
    for tag, perms in who.items():
        uid, _gid = _user351(tag, perms, servers=(P9_GM,))
        body = _text351(_Client351(uid).get("/server/%d/files" % P9_GM))
        got[tag] = ('data-action="testAlert"' in body, 'also needs the "Update game servers" permission' in body,
                    (_re351.search(r'"mods": (true|false)', body) or [None, None])[1])
    eq("Files & Config: Send test alert is there only for who may view the console; without 'Update game servers' the mods "
       "card names that permission and the page's script is told",
       got, {"manage": (False, True, "false"), "mods": (False, False, "true"), "alert": (True, True, "false")})
    got = _run351("mods", '<div id="box"></div>', [], "  const esc = String, escA = String, modLabel = function (m) { return m.id; };\n"
                  "  const _da = function (n) { return ' ' + n; }; let SF_CAN = {mods: true};\n"
                  + _cut351("server_files.js", "function modRow(") + r"""
  const has = function () { return [modRow({id: 'x'}, true), modRow({id: 'x'}, false)].map(function (h) { return h.indexOf('modAction') >= 0; }); };
  const yes = has(); SF_CAN = {mods: false};
  return {yes: yes, no: has()};
""")
    eq("Mods: Install and Remove are drawn only for who may press them", (got.get("yes"), got.get("no")),
       ([True, True], [False, False]))


def _s4_databases(st):
    """can.setup follows the setup route's own host rules."""
    perms = ("manage_databases", "manage_remotes", "view_servers")
    uid, _g = _user351("dbs", perms, hosts=(st.local, st.far))
    nohost, _g = _user351("dbs-nohost", perms, servers=(P9_GS,))
    from flask_login import login_user
    got = {}
    for tag, who, rid in (("own host", uid, st.far), ("panel host", uid, st.local), ("host not theirs", nohost, st.far),
                          ("superadmin, panel host", P9_ADMIN, st.local)):
        with _p9.test_request_context("/"):
            login_user(_db351.session.get(_User351, who))
            got[tag] = _dbr351._can_setup(_db351.session.get(_Remote351, rid))
    eq("Databases: Set up is offered for the hosts whose setup route takes the viewer: never the panel's own to anyone but a "
       "superadmin, nor a host outside their groups",
       got, {"own host": True, "panel host": False, "host not theirs": False, "superadmin, panel host": True})
    _p9_patch(_dbr351, "host_state", lambda remote, may_probe=False: ("unknown", None, {}))
    r = _Client351(P9_ADMIN).get("/api/server/%d/databases" % P9_GS)
    eq("Databases (route): the tab's answer carries it", ((r.get_json(silent=True) or {}).get("can") or {}).get("setup"), True)


def _group351(body, name):
    """The Groups page's card of the group `name`."""
    i = body.find(">%s<" % name)
    j = body.find('<div class="card mb-3">', i)
    return body[i:j if j > 0 else len(body)]


def _form351(body, gid):
    """That page's edit form of the group `gid`."""
    i = body.find('id="edit-group-%d"' % gid)
    return body[i:body.find("</form>", i)] if i > 0 else ""


def _s4_groups(st):
    boss, _g = _user351("boss", ("manage_groups", "manage_servers", "view_websites", "manage_websites"), hosts=(st.far,),
                        sites=(st.site,))
    _user351("cust", ("view_websites",), customer=True, sites=(st.site, st.other))
    _cu, mine = _user351("mine", ("view_websites",), customer=True, sites=(st.site,))      # one the boss may edit
    pages = {w: _text351(_Client351(u).get("/groups")) for w, u in (("boss", boss), ("super", P9_ADMIN))}
    head, edit, sup = _group351(pages["boss"], "p351-cust"), _form351(pages["boss"], mine), _form351(pages["super"], mine)

    def boxes(part, name):
        return [("disabled" in t) for t in _re351.findall(r"<input[^>]*name=\"%s\"[^>]*>" % name, part)]
    eq("Groups: a customer group is marked, the website in the viewer's reach is named and the other one only counted",
       (">Customer<" in head, "p351-seen" in head, "p351-other" in head, "outside your access" in head,
        "p351-other" in _group351(pages["super"], "p351-cust")), (True, True, False, True, True))
    perm = dict(_re351.findall(r'value="(\w+)"[^>]*?((?:disabled)?) ?(?:title="[^"]*")?>', edit))
    eq("Groups: on a customer group a delegated admin's host boxes and non-website permissions are disabled; the website "
       "permissions are not",
       (set(boxes(edit, "servers")), perm.get("manage_servers"), perm.get("view_websites")), ({True}, "disabled", ""))
    eq("Groups: a superadmin may tick every one of them (control)",
       (set(boxes(sup, "servers")), set(boxes(sup, "permissions"))), ({False}, {False}))


def _s4_websites(st):
    _p9_patch(_sw351, "proxy_status", lambda remote, proxy=None: (True, ""))
    _p9_patch(_sw351, "site_probe", lambda remote, site: (True, ""))
    _p9_patch(_fw351, "remote_ufw_status", lambda remote: {"installed": True, "enabled": True})
    uid, _g = _user351("sites", ("view_websites", "manage_websites", "add_websites", "manage_remotes"), hosts=(st.far,), sites=(st.site,))
    hosts = {h["id"]: h.get("exposure") for h in (_Client351(P9_ADMIN).get("/api/websites").get_json() or {}).get("hosts", [])}
    one = (_Client351(uid).get("/api/websites/%d" % st.site).get_json() or {}).get("exposure")
    eq("Websites (route): each host and a site's own answer say how visitors reach it",
       (hosts.get(st.far), hosts.get(st.local), one), ("tunnel", "public", "tunnel"))
    picker = {w: 'id="ws-add-customer-id"' in _page301("websites.html", u, can_add=True, site_admin=True)
              for w, u in (("delegated", uid), ("superadmin", P9_ADMIN))}
    eq("Add a website: only a superadmin is offered the customer to give it to", picker, {"delegated": False, "superadmin": True})


def _s4_updates():
    env, tpl = _p9.jinja_env, "{% include '_server_addons.html' %}"
    out = {}
    for name, nav in (("none", None), ("no", lambda: None), ("yes", lambda: "/updates")):
        had = env.globals.pop("updates_nav", None)
        if nav:
            env.globals["updates_nav"] = nav
        try:
            with _p9.test_request_context("/"):
                from flask_login import login_user
                login_user(_db351.session.get(_User351, P9_ADMIN))
                out[name] = "All updates" in env.from_string(tpl).render(
                    gs=_NS351(id=1, name="x"), server=_NS351(id=1, name="x"), addons=[], can_manage=True)
        finally:
            env.globals.pop("updates_nav", None)
            if had is not None:
                env.globals["updates_nav"] = had
    eq("Add-ons card: All updates is a link only for who may open that page", out, {"none": False, "no": False, "yes": True})


# ── 5. names, words and the keyboard ─────────────────────────────────────────────────────────────
def _s5_names(st):
    del st
    from panel.db.models import AuditLog as _Audit351
    rows = [_Audit351(username="p351", action="p351", success=s) for s in (True, False)]
    _db351.session.add_all(rows)
    _db351.session.commit()
    _ROWS351.extend((_Audit351, r.id) for r in rows)
    c = _Client351(P9_ADMIN)
    logs, dash = _text351(c.get("/logs")), _text351(c.get("/"))
    trash = [b for t in ("manage_groups.html", "manage_commands.html")
             for b in _re351.findall(r"<button[^>]*btn-outline-danger[^>]*>(?=\s*<i class=\"bi bi-trash\"[^>]*></i>\s*</button>)", _src351("templates", t))]
    eq("Groups and Commands: every button that is only a bin has a name", [("aria-label=" in b) for b in trash], [True, True])
    eq("Logs: an outcome is a word beside its dot", [w in logs for w in ("</span><span>Success</span>", "</span><span>Failed</span>")],
       [True, True])
    heads = _re351.findall(r"<th[^>]*data-sortkey=\"(\w+)\"[^>]*aria-sort=\"none\"[^>]*><button type=\"button\"[^>]*data-action=\"sortDashCol\"", dash)
    eq("Dashboard: each sortable column has a real button in its heading", sorted(set(heads)), ["name", "players", "status", "type"])
    eq("Server page: the address to copy is a button",
       bool(_re351.search(r'<button type="button" class="connect-pill"[^>]*data-action="copyConnect"', _src351("templates", "server_detail.html"))), True)
    eq("No page has a click-to-copy address that is not a button",
       [t for t in sorted(os.listdir(os.path.join(_root, "panel", "templates"))) if t.endswith(".html")
        and _re351.search(r"<(?!button)\w+[^>]*\bcopy-addr\b", _src351("templates", t))], [])


def _s5_sort():
    page = ('<table><thead><tr><th data-sortkey="name" aria-sort="none"><button id="n"><span class="dash-caret"></span></button></th>'
            '<th data-sortkey="cpu" aria-sort="none"><button id="c"><span class="dash-caret"></span></button></th></tr></thead><tbody></tbody></table>')
    got = _run351("sort", page, [], "  const reattachProgressRows = function () {};\n"
                  "  const table = document.body.querySelector('table'); table.tBodies = [table.querySelector('tbody')];\n"
                  "  table.querySelectorAll = (function (q) {\n"
                  "    return function (s) { return q.call(table, s.trim().split(/\\s+/).pop()); }; })(table.querySelectorAll);\n"
                  + _cut351("dashboard.js", "window.sortDashCol = ") + r"""
  const said = function () { return document.body.querySelectorAll('th').map(function (h) { return h.getAttribute('aria-sort'); }); };
  window.sortDashCol('name', $('n')); const a = said();
  window.sortDashCol('name', $('n')); const b = said();
  window.sortDashCol('cpu', $('c'));
  return {a: a[0], b: b[0], other: a[1], c: said()[0]};
""")
    eq("Dashboard: the heading's button sorts, and the heading says which way and that the others do not",
       (sorted([got.get("a") or "", got.get("b") or ""]), got.get("other"), got.get("c")), (["ascending", "descending"], "none", "none"))


def _s5_texts():
    m = _re351.search(r'pattern="(\[A-Za-z0-9_[^"]*)"', _src351("templates", "_website_php.html"))
    page = '<div id="box"></div>'
    got = _run351("pattern", page, [], "  const re = new RegExp('^(?:' + %s + ')$', 'v');\n"
                  "  return {ok: re.test('Europe/Paris'), no: re.test('a b')};\n" % _json351.dumps(m.group(1) if m else "("))
    eq("PHP tab: the time zone field's pattern is one browsers accept (the v flag), so it is checked at all",
       (got.get("ok"), got.get("no")), (True, False))
    host = _src351("templates", "remote_manage.html")
    says = "Tailscale SSH keeps working regardless"
    eq("Host page: Tailscale SSH is only said to keep working where it is on",
       [bool(_re351.search(r"\{% if status and status\.tailscale_ssh\.enabled %\}\s*(?:<[^>]*>\s*)*[^<{]*$", host[:i.start()]))
        for i in _re351.finditer(says, host)], [True] * host.count(says))


def _cleanup351():
    _db351.session.rollback()
    for model, rid in _ROWS351:
        row = _db351.session.get(model, rid)
        if row is not None:
            _db351.session.delete(row)
            _db351.session.commit()


def _ran351(step, *args):
    import traceback
    try:
        step(*args)
        return ""
    except Exception:  # noqa: BLE001 - a section that raises is reported by name and the rest still run
        _db351.session.rollback()
        return traceback.format_exc()[-1500:]


_trips351 = len(_P9_TRIPPED)
with _p9.app_context():
    try:
        _p9_arm(who="part351")
        _p9_quiet_lookups()
        _p9_patch(_core351, "run_command", lambda *a, **k: ("", "", 1))
        _st351 = _rows351()
        for _sec351 in (_s1_uploads, _s1_late_list, _s1_open_file, _s2_add, _s2_notes, _s2_settings, _s2_proxy, _s3_hosts,
                        _s3_config, _s3_history, _s3_databases, _s3_copy, _s4_updates, _s5_sort, _s5_texts):
            _why351 = _ran351(_sec351)
            check("part351: %s ran to the end" % _sec351.__name__, not _why351, _why351)
        for _sec351 in (_s1_new_file, _s4_files_page, _s4_databases, _s4_groups, _s4_websites, _s5_names):
            _why351 = _ran351(_sec351, _st351)
            check("part351: %s ran to the end" % _sec351.__name__, not _why351, _why351)
        eq("part351: nothing reached a host (part12's tripwire)", _P9_TRIPPED[_trips351:], [])
    finally:
        _p9_restore_all()
        _cleanup351()
