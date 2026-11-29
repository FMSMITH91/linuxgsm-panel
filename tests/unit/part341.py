"""Part 341 of the unit suite: the Updates page's panel Update now asks once, and "already up to date" is not an error.

1. The link (/server-management?update=panel#updates, and a host's ?update=os): the page takes ?update= out of its
   address as it loads (the other parameters and the #tab kept), so the reload after the panel's restart, a refresh
   or Back never asks again; the panel's confirmation opens only while the update check still offers an update, and
   the reload after the restart goes to the address without ?update= even where the address could not be changed.
2. The card's Update now: an answer that there is nothing to install (a second click, another tab updated it) is
   the card's "You're up to date", never a red line; a click while an update is still being installed keeps its
   own words.
3. POST /api/panel/update says up_to_date when there was nothing to install, through panel_self_update.

HOW IT RUNS. The page's two scripts (remote_manage.js, remote_manage_host.js) run in node over a small page model
(its address, history, timers, a confirmation that records itself, a server answering the update status, the update
and its log); the reproduced run is played through: load, confirm, restart, reload, the next load. The route runs
through part12's app, every host call at its seam (part12's tripwire armed).
"""
import json as _json341
import os
import shutil as _shutil341
import subprocess as _sp341  # nosec B404 - node over the panel's own scripts
import tempfile as _tf341

from unit import REPO_ROOT as _ROOT341
from unit.part01 import check, eq, skip
from unit.part12 import P9_ADMIN, _P9_TRIPPED, _p9, _p9_arm, _p9_client, _p9_json, _p9_patch, _p9_restore_all
from panel.ops import system_ops as _so341

_HARNESS341 = r"""'use strict';
const fs = require('fs'), vm = require('vm'), path = require('path');
const cfg = JSON.parse(fs.readFileSync(0, 'utf8'));
const FILES = cfg.files.map(f => fs.readFileSync(path.join(cfg.js, f), 'utf8'));
const settle = () => new Promise(r => setImmediate(r));
async function flush(){ for (let i = 0; i < 20; i++) await settle(); }
// Anything the scripts touch that this page model does not: a callable that answers itself, so a
// card this run does not look at never stops the scripts.
const U = new Proxy(function(){}, {
  get(t, k){ if (k === Symbol.toPrimitive) return () => 0; if (k === 'then') return undefined;
             if (k === Symbol.iterator) return function*(){}; if (k === 'length') return 0; return U; },
  apply(){ return U; }, construct(){ return U; }, set(){ return true; }});
function elem(id, doc){
  const rec = {id, innerHTML: '', value: '', disabled: false, open: false, style: {}, dataset: {},
    get textContent(){ return rec.innerHTML; }, set textContent(v){ rec.innerHTML = String(v); },
    className: '', children: [], href: '',
    classList: {add(){}, remove(){}, toggle(){}, contains(){ return false; }},
    getAttribute(){ return null; }, setAttribute(){}, removeAttribute(){}, hasAttribute(){ return false; },
    closest(sel){ return (id === 'updates' && sel === '[data-mtab]') ? doc.panelCard : null; },
    querySelector(){ return null; }, querySelectorAll(){ return []; }, addEventListener(){},
    appendChild(c){ rec.children.push(c); return c; }, getBoundingClientRect(){ return {left: 0, right: 0}; },
    scrollIntoView(){}, focus(){}};
  return new Proxy(rec, {get(t, k){ return (k in t) ? t[k] : U; }});
}
// One page load at `url`, answered by `server`: the two scripts run as the page runs them, then its load event.
function page(url, server, opts){
  opts = opts || {};
  const out = {dialogs: [], went: null, errors: [], posts: 0, renders: [], checks: 0};
  let href = new URL(url, 'https://panel.test').href;
  const loc = {
    get href(){ return href; }, get search(){ return new URL(href).search; }, get pathname(){ return new URL(href).pathname; },
    get hash(){ return new URL(href).hash; },
    reload(){ out.went = {how: 'reload', url: href}; }, replace(u){ out.went = {how: 'replace', url: new URL(u, href).href}; }};
  const hist = {state: null, replaceState(st, ti, u){ if (opts.noReplace) throw new Error('SecurityError'); href = new URL(u, href).href; }};
  const els = {}, doc = {};
  doc.panelCard = elem('panel-card', doc);
  doc.panelCard.getAttribute = (a) => a === 'data-mtab' ? 'panel' : null;
  Object.assign(doc, {readyState: 'complete', body: elem('body', doc),
    getElementById(id){ return els[id] || (els[id] = elem(id, doc)); }, querySelector(){ return null; },
    querySelectorAll(){ return []; }, addEventListener(){}, createElement(){ return elem('', doc); },
    createTextNode(s){ return {textContent: s}; }});
  const listeners = {}, timers = [], intervals = [];
  const ctx = {document: doc, location: loc, history: hist, URL, URLSearchParams, console, JSON, Promise, Set, Map,
    MOUNT: '/lgsm', REMOTE_ID: 1, IS_LOCAL: true, REMOTE_NAME: 'panel',
    setTimeout(fn){ timers.push(fn); return timers.length; }, clearTimeout(){},
    setInterval(fn){ intervals.push(fn); return intervals.length; }, clearInterval(i){ intervals[i - 1] = null; },
    addEventListener(ev, fn){ (listeners[ev] = listeners[ev] || []).push(fn); }, removeEventListener(){},
    confirmDialog(o){ out.dialogs.push(o.title); if (opts.confirm) o.onConfirm(); },
    fetch(u, o){
      const ans = server(String(u).replace(/^\/lgsm/, ''), (o && o.method) || 'GET', out);
      if (ans === undefined) return new Promise(() => {});      // a card this run does not drive: no answer
      return Promise.resolve({ok: true, status: 200, json(){ return Promise.resolve(ans); }});
    }};
  ctx.window = ctx;
  ctx.t = s => s; ctx.escapeHtml = s => String(s).replace(/[&<>"']/g, c => '&#' + c.charCodeAt(0) + ';');
  ctx.tf = (s, v) => s.replace(/\{(\w+)\}/g, (m, k) => (v && k in v) ? String(v[k]) : m);
  ctx.tfHtml = (s, v) => s.replace(/\{(\w+)\}/g, (m, k) => (v && k in v) ? String((v[k] && v[k].html) || v[k]) : m);
  vm.createContext(ctx);
  FILES.forEach((src, i) => { try { vm.runInContext(src, ctx, {filename: 'f' + i}); } catch (e) { out.errors.push(String(e).split('\n')[0]); } });
  const api = {out, els, loc,
    load: async () => { (listeners.load || []).forEach(fn => fn({})); await flush(); },
    tick: async () => { intervals.slice().forEach(fn => fn && fn()); await flush(); },
    timers: async () => { const t = timers.splice(0); t.forEach(fn => fn()); await flush(); },
    call: async (name) => { ctx[name](); await flush(); }};
  return api;
}
function panelServer(st){
  return function(u, method, out){
    if (u.startsWith('/api/panel/update-status')) {
      out.checks++;
      return st.phase === 'old'
        ? {git: true, update_available: true, behind: 1, current_version: '2026.1.1', current_sha: 'aaaa111', remote_sha: 'bbbb222', boot_id: 'b1'}
        : {git: true, update_available: false, behind: 0, current_version: '2026.1.2', current_sha: 'bbbb222', boot_id: 'b2'};
    }
    if (u === '/api/panel/update' && method === 'POST') {
      out.posts++;
      if (st.answer) return st.answer;
      if (st.phase === 'old') { st.phase = 'new'; return {success: true, message: 'Update started'}; }
      return {success: false, message: 'The panel is already up to date.', up_to_date: true};
    }
    if (u === '/api/panel/update-log') {
      return {exists: true, lines: ['=== installer exit 0 ==='], finished: true, outcome: 'done', boot_id: st.phase === 'old' ? 'b1' : 'b2'};
    }
    return undefined;
  };
}
// An element the page made, or a blank one when it never asked for it (a run that went another way).
const el = (p, id) => p.els[id] || {innerHTML: '', disabled: null};
// The run reproduced: Update now on the Updates page, the confirmation, the restart, the reload, the next load.
async function restartRun(opts){
  const st = {phase: 'old'};
  const a = page('/lgsm/server-management?update=panel#updates', panelServer(st), Object.assign({confirm: true}, opts));
  await a.load();
  const afterLoad = a.loc.href;
  await a.tick(); await a.timers();
  const went = a.out.went;
  const b = page(went ? went.url : a.loc.href, panelServer(st), {confirm: false});
  await b.load();
  return {errors: a.out.errors.concat(b.out.errors), first: a.out.dialogs.length, posts: a.out.posts, afterLoad,
          went, second: b.out.dialogs.length, msg: el(a, 'pu-msg').innerHTML};
}
(async () => {
  const res = {};
  res.run = await restartRun({});
  res.noReplace = await restartRun({noReplace: true});
  // A stale link (an old tab, a bookmark): the panel is already on the newest release.
  const s = page('/lgsm/server-management?update=panel#updates', panelServer({phase: 'new'}), {});
  await s.load();
  res.stale = {errors: s.out.errors, dialogs: s.out.dialogs.length, checks: s.out.checks, href: s.loc.href,
               status: el(s, 'pu-status').innerHTML};
  // Another tab already updated it: the card's Update now (the click _doPanelUpdate handles).
  const c = page('/lgsm/server-management#panel', panelServer({phase: 'new'}), {confirm: true});
  await c.load(); await c.call('_doPanelUpdate');
  res.click = {errors: c.out.errors, posts: c.out.posts, msg: el(c, 'pu-msg').innerHTML, checks: c.out.checks,
               disabled: el(c, 'pu-update-btn').disabled, status: el(c, 'pu-status').innerHTML};
  const busy = 'An update is being installed right now — check again once it has finished.';
  const r = page('/lgsm/server-management#panel', panelServer({phase: 'new', answer: {success: false, message: busy}}), {confirm: true});
  await r.load(); await r.call('_doPanelUpdate');
  res.running = {errors: r.out.errors, msg: el(r, 'pu-msg').innerHTML, disabled: el(r, 'pu-update-btn').disabled};
  // The host packages' Update now: Install updates opens, and the address keeps its other parameters.
  const o = page('/lgsm/remote/1?tab=x&update=os#os-updates', () => undefined, {});
  await o.load();
  res.os = {errors: o.out.errors, dialogs: o.out.dialogs, href: o.loc.href};
  // No ?update= at all: nothing opens, nothing is asked (control).
  const n = page('/lgsm/server-management#panel', panelServer({phase: 'old'}), {});
  await n.load();
  res.none = {errors: n.out.errors, dialogs: n.out.dialogs.length, checks: n.out.checks, href: n.loc.href};
  process.stdout.write(JSON.stringify(res));
})().catch(e => process.stdout.write(JSON.stringify({error: String(e && e.stack || e)})));
"""


def _node341(name):
    """The harness's results, or None (skipped by name) where node is not installed."""
    node = _shutil341.which("node")
    if not node:
        skip(name, "node is not installed here")
        return None
    tmp = _tf341.mkdtemp(prefix="p341-")
    try:
        path = os.path.join(tmp, "harness.js")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(_HARNESS341)
        cfg = {"js": os.path.join(_ROOT341, "panel", "static", "js"), "files": ["remote_manage.js", "remote_manage_host.js"]}
        r = _sp341.run([node, path], input=_json341.dumps(cfg),  # nosec B603 - node on this part's harness
                       capture_output=True, text=True, timeout=60, check=False)
        try:
            return _json341.loads(r.stdout)
        except ValueError:
            return {"error": (r.stdout + r.stderr)[-1200:]}
    finally:
        _shutil341.rmtree(tmp, ignore_errors=True)


def _s1_link(got):
    run, held = got.get("run") or {}, got.get("noReplace") or {}
    eq("update link: the Updates page's Update now opens the panel's confirmation once, and one update is sent",
       (run.get("first"), run.get("posts")), (1, 1))
    eq("update link: once the page has loaded, its address no longer holds ?update= (the path kept)",
       run.get("afterLoad"), "https://panel.test/lgsm/server-management#panel")
    eq("update link: after the restart the page reloads at an address without ?update=, even where it was never removed",
       [((w or {}).get("url") or "") for w in (run.get("went"), held.get("went"))],
       ["https://panel.test/lgsm/server-management#panel", "https://panel.test/lgsm/server-management#updates"])
    eq("update link: the reloaded page does not ask to update the panel again", (run.get("second"), held.get("second")), (0, 0))
    check("update link: the run itself finished as an update (control)", "Update complete" in (run.get("msg") or ""), run.get("msg"))


def _s1_stale(got):
    stale = got.get("stale") or {}
    eq("update link: a stale link with nothing to install opens no confirmation, and the address is cleaned",
       (stale.get("dialogs"), stale.get("checks"), stale.get("href")), (0, 1, "https://panel.test/lgsm/server-management#panel"))
    check("update link: ...and the card shows You're up to date", "You're up to date" in (stale.get("status") or ""), stale.get("status"))


def _s1_others(got):
    eq("update link: the page's scripts ran with no error",
       [k for k in ("run", "noReplace", "stale", "click", "running", "os", "none") if (got.get(k) or {}).get("errors") != []], [])
    osr = got.get("os") or {}
    eq("update link: ?update=os opens Install updates once and keeps the address's other parameters",
       (osr.get("dialogs"), osr.get("href")), (["Install updates"], "https://panel.test/lgsm/remote/1?tab=x#overview"))
    none = got.get("none") or {}
    eq("update link: with no ?update= nothing opens and the update check is not asked (control)",
       (none.get("dialogs"), none.get("checks"), none.get("href")), (0, 0, "https://panel.test/lgsm/server-management#overview"))


def _s2_click(got):
    click, running = got.get("click") or {}, got.get("running") or {}
    eq("Update now: 'already up to date' is the card's up-to-date state, not a red error",
       (click.get("posts"), click.get("msg"), click.get("disabled")), (1, "", False))
    check("Update now: ...the card shows You're up to date", "You're up to date" in (click.get("status") or ""), click.get("status"))
    check("Update now: a click while an update is still being installed keeps its own message",
          "An update is being installed right now" in (running.get("msg") or "") and running.get("disabled") is False,
          running.get("msg"))


def _status341(**extra):
    base = {"git": True, "update_available": False, "behind": 0, "ci_state": "passing", "current_sha": "aaaa111"}
    base.update(extra)
    return lambda force=False: dict(base)


def _s3_route():
    c = _p9_client(P9_ADMIN)
    _p9_patch(_so341, "_is_git_checkout", lambda: True)
    _p9_patch(_so341, "_tracked_branch", lambda: "main")
    _p9_patch(_so341, "_launch_installer", lambda **k: (True, "Update started"))
    _p9_patch(_so341, "panel_update_status", _status341())
    eq("POST /api/panel/update: nothing to install answers up_to_date with its message",
       _p9_json(c.post("/api/panel/update")),
       {"success": False, "message": "The panel is already up to date.", "up_to_date": True})
    busy = "An update is being installed right now \u2014 check again once it has finished."
    _p9_patch(_so341, "panel_update_status", _status341(update_running=True, message=busy))
    eq("POST /api/panel/update: an update still being installed is not up_to_date and keeps its message (control)",
       _p9_json(c.post("/api/panel/update")), {"success": False, "message": busy, "up_to_date": False})
    _p9_patch(_so341, "panel_update_status", _status341(update_available=True, behind=1, target_sha="b" * 40))
    eq("POST /api/panel/update: an update to install starts, not up_to_date (control)",
       _p9_json(c.post("/api/panel/update")), {"success": True, "message": "Update started", "up_to_date": False})


_got341 = _node341("update link: the page's scripts in node")
if _got341 is not None:
    check("update link: the node harness ran", "error" not in _got341, _got341.get("error"))
    _s1_link(_got341)
    _s1_stale(_got341)
    _s1_others(_got341)
    _s2_click(_got341)
_trips341 = len(_P9_TRIPPED)
with _p9.app_context():
    try:
        _p9_arm(who="part341")
        _s3_route()
        eq("part341: nothing reached a host (part12's tripwire)", _P9_TRIPPED[_trips341:], [])
    finally:
        _p9_restore_all()
