// base.html's shared behaviour. Every global a script here reads but does not define itself (one this
// file, another script or a template's inline <script> assigns, or a vendor library) is declared in
// .eslintrc.json beside it, so ESLint's no-undef is accurate: add a new one there, and drop a gone one.
// Its XSS-heuristic findings (innerHTML sites) are left visible on purpose, not suppressed; when the
// file was created each site was checked to escape with escapeHtml(), restore an element's own
// markup, or assign a literal.

// ── What the markup-driven dispatchers may call ─────────────────────────────────────────────
// data-action and data-ajax-after name a global function, and the dispatcher called whatever
// window[name] was — native fetch, open or eval included, and this file's own fetch WRAPPER, which
// adds the CSRF token to every POST. The nonce CSP stops injected markup running script; an
// unguarded dispatcher turned that same markup back into authenticated, CSRF-valid requests on the
// next click. Refused: any native function, the panel's own request/markup primitives (by name),
// and the internal helpers named _r<digits>… (_r30c_bkSave posts any JSON to any URL it is given;
// none of them is a data-action). This is a deny list over a page's own functions, so it narrows
// what injected markup could reach rather than closing it: the boundary is the CSP and the
// escaping, with two more layers for forms (server-rendered tokens, below).
var _ACTION_DENY = {fetch: 1, refreshSection: 1, confirmDialog: 1, sessionExpired: 1,
                    _submitAjaxForm: 1, ensureCsrfFields: 1, ajaxForm: 1, backupUpload: 1};
var _R_HELPER = new RegExp('^_r[0-9]');
function _actionFn(name){
  if (typeof name !== 'string' || !name || _ACTION_DENY[name] || _R_HELPER.test(name)) return null;
  if (!Object.prototype.hasOwnProperty.call(window, name)) return null;
  var fn = window[name];
  if (typeof fn !== 'function') return null;
  try {
    if (/\{\s*\[native code\]\s*\}\s*$/.test(Function.prototype.toString.call(fn))) return null;
  } catch (e) { return null; }
  return fn;
}

// ── The console's command history ends with the session ─────────────────────────────────────
// console_history.js keeps each account's console commands per server in localStorage (Up/Down in the
// command box), and they carry rcon and server passwords. A page drawn signed out (after Sign Out,
// or a session that expired or was revoked) means nobody is signed in on this browser: drop them
// all, so the next person to use it cannot read them from the box or from devtools.
function _r37d_dropCmdHistory(){
  try {
    var drop = [];
    for (var i = 0; i < localStorage.length; i++) {
      var k = localStorage.key(i);
      if (k && k.indexOf('sd.cmdHistory.') === 0) drop.push(k);   // i18n-ignore: a storage key
    }
    drop.forEach(function(k){ localStorage.removeItem(k); });
  } catch (e) { /* storage refused: nothing was kept there */ }
}
if (window.SIGNED_IN !== true) _r37d_dropCmdHistory();

// ── Live cross-user updates ───────────────────────────────────────────────
// A shared Socket.IO connection (created lazily, reused by the console page) plus a
// helper to subscribe to server-pushed events. Used so that when one user adds or
// removes a game server, every other open session reflects it live.
window.ensureSocket = function(){
  if(!window.socket && window.io){
    try { window.socket = io({ path: MOUNT + '/socket.io', transports: ['websocket', 'polling'] }); }
    catch(e){ window.socket = null; }
  }
  return window.socket;
};
// ── Uninstalling a game server ────────────────────────────────────────────────────────────────
// Lives here, not on the host page, because uninstall was only reachable from Remote Servers ->
// a host -> the Overview tab -> a table far down it. The servers themselves live on the
// dashboard, which offered no way to remove one at all. Delegated on document so any page that
// renders an .uninstall-form gets the same gate, and so it survives a list re-render.
// Uninstall a game server from the list: in-app confirm + type-the-username gate, then submit the
// form (a full POST — this admin page reloads to show the server gone). Delegated so it survives
// any list re-render.
document.addEventListener('click', function(e){
  var b = e.target.closest && e.target.closest('.uninstall-trigger');
  if(!b) return;
  var form = b.closest('form'); if(!form) return;
  var name = form.getAttribute('data-server-name') || '';
  var short = form.getAttribute('data-server-short') || '';
  // The server's databases are deleted with it (routes/databases.py), so the dialog names them. Asked
  // of the panel only (no host), and a viewer who may not list them gets the dialog without them.
  var sid = /\/servers\/(\d+)\/delete$/.exec(form.getAttribute('action') || '');
  var dbs = sid ? fetch((window.MOUNT || '') + '/api/server/' + sid[1] + '/databases?names=1', {cache: 'no-store'})
    .then(function(r){ return r.ok ? r.json() : {}; }).then(function(d){ return (d && d.names) || []; })
    .catch(function(){ return []; }) : Promise.resolve([]);
  dbs.then(function(names){ _uninstallDialog(form, name, short, names); },
           function(){ _uninstallDialog(form, name, short, []); });
});
function _uninstallDialog(form, name, short, names){
  confirmDialog({
    title:'Uninstall server', icon:'trash', confirmClass:'btn-danger', confirmLabel:'Uninstall',
    body:tfHtml('Uninstall {name}? This permanently deletes the server, all its files, AND every backup it has — this cannot be undone.',
                {name: {html: '<strong data-no-i18n>'+escapeHtml(name)+'</strong>'}})
         + (names.length ? '\n' + tfHtml('Its databases are deleted too: {names}. A copy of each is kept on the host for 30 days.',
                                          {names: names.join(', ')}) : ''),
    requireText: short,
    requireLabel:tf('Type the server’s username ({user}) to confirm:', {user: short}),
    // form.submit() is a NATIVE post: no fetch wrapper, so no X-CSRFToken header, so the hidden
    // field is the only token there is — and this list is re-rendered by refreshSection after an
    // import, which brings back the server's markup without it. Belt as well as braces: panel.js
    // re-arms after every swap, and this re-arms the one form about to be submitted.
    //
    // Uninstall is a step_up_required route (the form carries data-step-up): a sign-in past the
    // confirmation window confirms the password in a dialog here first, as the ajax forms do, rather
    // than being sent to the confirm page and having to start again.
    onConfirm:function(){
      var go = function(){ if (window.ensureCsrfFields) window.ensureCsrfFields(form); form.submit(); };
      if (form.hasAttribute('data-step-up') && window.stepUpThen) window.stepUpThen(go, form.getAttribute('data-step-up-totp') === '1');
      else go();
    }
  });
}

window.onServersChanged = function(cb){
  var s = window.ensureSocket();
  if(s){ s.on('servers_changed', cb); }
};
// An open WebSocket makes a page ineligible for the browser's back/forward cache
// (bfcache), which slows down back/forward navigation. Close the socket when the page is
// hidden so it can be cached, and reconnect when it's shown again (incl. restored from
// bfcache). Listeners registered on the socket object survive the disconnect/reconnect.
window.addEventListener('pagehide', function(){
  try { if(window.socket && window.socket.connected) window.socket.disconnect(); } catch(e){}
});
window.addEventListener('pageshow', function(ev){
  if(ev.persisted && window.socket){ try { window.socket.connect(); } catch(e){} }
});

(function(){
  var _fetch = window.fetch.bind(window);

  // ── Session expiry: one place that reacts, for the whole panel ────────────────────────────
  // A page is a snapshot of a moment when you were signed in. The cookie does not ask the page
  // before it expires, so an open tab (or one restored from the back/forward cache) stays fully
  // rendered and completely dead — and every click then hit an endpoint that answered with the
  // login page, which the caller tried to read as JSON. That is where the errors came from. The
  // server now answers those calls 401 + X-Auth-Required; this takes the whole tab to /login.
  function _loginPath(){ return (window.MOUNT || '') + '/login'; }
  function _onLoginPage(){ return location.pathname.indexOf(_loginPath()) === 0; }
  // Only a page rendered for a signed-in user has a session that can expire. The login page was
  // the one signed-out page special-cased: an invitee on /invite/<token> who switched apps for a
  // minute came back to a ping, a 401, "Your session expired" and location.replace to /login —
  // the form they were filling gone, and Back unable to return to it.
  function _signedIn(){ return window.SIGNED_IN === true; }
  var _expiredHandled = false;
  window.sessionExpired = function(){
    // in-flight polls all 401 at once: redirect once
    if (_expiredHandled || _onLoginPage() || !_signedIn()) return;
    _expiredHandled = true;
    var here = location.pathname + location.search;
    try { if (window.toast) toast('Your session expired — signing you back in.', 'warning'); } catch(e){}
    // Keep where they were, so logging back in lands on the page they were actually using.
    location.replace(_loginPath() + '?next=' + encodeURIComponent(here));
  };

  // When the person last used the page. Starts at load: opening a page is a use of it.
  var _lastInput = Date.now(), _INPUT_GRACE_MS = 10000;
  ['pointerdown', 'keydown', 'wheel', 'touchstart'].forEach(function(ev){
    document.addEventListener(ev, function(){ _lastInput = Date.now(); }, {capture: true, passive: true});
  });
  var _confirmHandled = false;
  function _goConfirm(){
    if (_confirmHandled) return;
    _confirmHandled = true;
    var here = location.pathname + location.search;
    location.assign((window.MOUNT || '') + '/account/reauth?next=' + encodeURIComponent(here));
  }
  // A request fetch can send twice: a URL (not a Request, whose body reads once) with no body,
  // text, form data or URL parameters (a stream reads once).
  function _reusable(input, b){
    if (typeof input !== 'string' && !(typeof URL !== 'undefined' && input instanceof URL)) return false;
    return b == null || typeof b === 'string' || (typeof FormData !== 'undefined' && b instanceof FormData)
      || (typeof URLSearchParams !== 'undefined' && b instanceof URLSearchParams);
  }
  // The page's token, everywhere it is kept: window.CSRF and every form's hidden field.
  function _setCsrf(t){
    window.CSRF = t;
    document.querySelectorAll('input[name="csrf_token"]').forEach(function(i){ i.value = t; });
    var m = document.querySelector('meta[name="csrf-token"]');
    if (m) m.setAttribute('content', t);
  }
  window.fetch = function(input, init){
    init = init || {};
    var method = (init.method || 'GET').toUpperCase();
    var h = new Headers(init.headers || {});
    if (method !== 'GET' && method !== 'HEAD') {
      if (!h.has('X-CSRFToken')) h.set('X-CSRFToken', window.CSRF);
    }
    // Mark every in-page fetch, GET included. It lets form-POST endpoints answer with JSON
    // (update in place) instead of a full redirect+reload — and it is how the server tells an
    // in-page call from a browser navigation when the session has expired, so it can answer
    // with a 401 a script can act on rather than a login page a script cannot parse.
    if (!h.has('X-Requested-With')) h.set('X-Requested-With', 'XMLHttpRequest');
    // A fetch with no click, key press, tap or scroll in the last few seconds was started by a
    // timer (a poll, a wake-up check), not by the person: the server then leaves the login's idle
    // clock alone, so an open tab no longer keeps a session alive forever (session_cookie.py).
    if (Date.now() - _lastInput > _INPUT_GRACE_MS && !h.has('X-Panel-Background')) h.set('X-Panel-Background', '1');
    init.headers = h;
    return _fetch(input, init).then(function(r){
      // Refused for a stale page token (the session changed while the page was open): the reply
      // carries this session's token (account_security._csrf_refused). Take it, and send the same
      // request once more — the refused one ran nothing. Not for a body that can be read only once.
      if (r.status === 400 && r.headers.get('X-CSRF-Renewed') === '1' && !init._csrfRetried && _reusable(input, init.body)) {
        return r.clone().json().then(function(j){
          if (!j || typeof j.csrf_token !== 'string' || !j.csrf_token) return r;
          _setCsrf(j.csrf_token);
          h.set('X-CSRFToken', j.csrf_token);
          if (init.body && typeof init.body.set === 'function' && init.body.has && init.body.has('csrf_token')) init.body.set('csrf_token', j.csrf_token);
          init._csrfRetried = true;
          return window.fetch(input, init);
        }, function(){ return r; });
      }
      if (r.status === 401 && r.headers.get('X-Auth-Required')) window.sessionExpired();
      // A high-risk action after the confirmation window (account_guard.step_up_required): the
      // whole tab goes to the confirm page, which comes back here; the action is then clicked again.
      else if (r.status === 403 && r.headers.get('X-Reauth-Required') === '1') _goConfirm();
      return r;
    });
  };

  // A tab restored from the back/forward cache never re-asked the server anything — it is the old
  // page, pixel for pixel, cookie or no cookie. Ask once on wake-up; the 401 handler above does
  // the rest. Cheap enough to also do when a long-backgrounded tab is focused again.
  var _lastPing = Date.now();
  function _pingAuth(){
    if (_expiredHandled || _onLoginPage() || !_signedIn()) return;
    _lastPing = Date.now();
    window.fetch((window.MOUNT || '') + '/api/auth/ping', {cache: 'no-store'}).catch(function(){});
  }
  window.addEventListener('pageshow', function(ev){ if (ev.persisted) _pingAuth(); });
  document.addEventListener('visibilitychange', function(){
    if (!document.hidden && Date.now() - _lastPing > 60000) _pingAuth();
  });
  // Give ONE POST form, built or about to be sent by a panel script, its hidden token if it has none.
  // Every POST form a template draws carries the token the server rendered into it (also after
  // refreshSection swaps a region in: that markup is the server's too), so nothing here walks the
  // page. It used to: on load and after every swap it gave EVERY POST form in the document a
  // token, an injected <form> included, which a native submit then sent as a CSRF-valid request
  // (`form-action 'self'` allows any route). A script passes the form it is about to submit.
  //
  // The fetch wrapper above covers everything submitted with fetch(); this covers form.submit(),
  // which fires no 'submit' event, so a delegated listener could not have.
  window.ensureCsrfFields = function(form){
    if (!form || form.tagName !== 'FORM') return;
    var m = (form.getAttribute('method') || 'GET').toUpperCase();
    if (m === 'POST' && !form.querySelector('input[name="csrf_token"]')) {
      var i = document.createElement('input');
      i.type = 'hidden'; i.name = 'csrf_token'; i.value = window.CSRF;
      form.appendChild(i);
    }
  };
})();

// Escape a string for safe interpolation into innerHTML — use this whenever a
// server- or user-provided value goes into markup. Available on every page.
// escapeHtml is defined in <head> so it exists before any page script runs.

// Language picker — one delegated handler for every page's <select data-lang-select>
// (sidebar, login, account, setup wizard; all extend this template). The target URL rides
// in a data-attribute so no Jinja sits in a JS-parsed context, then LANGCODE is swapped for
// the chosen value. Sets the language server-side, then re-renders the sidebar + main content in
// place in the new language (both are plain links / delegated handlers) — no full-page reload.
// Two quick picks (fr, then es, on a slow link) sent two catalog fetches and two saves with nothing
// saying which was newest: the fr catalog arriving last put the page, and every picker, back in
// French, and the saves raced the same way on the server. Each pick takes a number; only the newest
// pick's catalog is applied or warns, and each save is sent once the one before it has answered,
// so the server's last write is the last pick. A save that never answers (a stalled connection;
// fetch has no timeout of its own) is given up after _r21cLangSaveMs: it held every later pick's
// save behind it for the life of the page, so the server kept the old language while the page
// showed the new one.
var _r20cLangSeq = 0, _r20cLangSaved = Promise.resolve(), _r21cLangSaveMs = 15000;
document.addEventListener('change', function(e){
  var el = e.target;
  if (!el || !el.matches || !el.matches('select[data-lang-select]') || !el.value) return;
  var lang = el.value, tmpl = el.getAttribute('data-lang-url') || '';
  _r20cLangSeq += 1;
  var mine = _r20cLangSeq;
  // Save the choice (session + profile) for next load. NOT fire-and-forget: if the profile write
  // fails the language still changes here and now, but it will not follow you to another device —
  // and silently pretending otherwise is how a preference appears to "not stick".
  // POST, because set-language only writes the PROFILE on POST: as a GET it was a state change
  // CSRF could not cover. The wrapper above adds the token; pre-login there is no user row to
  // write, and the session half of the switch works on either method.
  if (tmpl) _r20cLangSaved = _r20cLangSaved.then(function(){
    var ctl = window.AbortController ? new AbortController() : null;
    var timer = ctl ? setTimeout(function(){ ctl.abort(); }, _r21cLangSaveMs) : null;
    return fetch(tmpl.replace('LANGCODE', encodeURIComponent(lang)) + '?ajax=1',
                 {method: 'POST', cache: 'no-store', signal: ctl ? ctl.signal : undefined})
      .then(function(r){ return r.ok ? r.json() : null; })
      .then(function(d){
        if (mine === _r20cLangSeq && d && d.success === false && window.toast) toast(d.message || 'Saved for this session only.', 'warning');
      })
      .catch(function(){})
      .then(function(){ if (timer) clearTimeout(timer); });
  });
  // …and flip the UI right now: fetch the new language's catalog and re-translate the page in place,
  // no reload (window.setLang reverts every node to its stored English, then applies the new catalog).
  fetch(MOUNT + '/api/i18n/' + encodeURIComponent(lang), {cache: 'no-store'})
    .then(function(r){ return r.json(); })
    .then(function(catalog){
      if (mine !== _r20cLangSeq) return;   // a later pick is on its way; it decides the language
      if (window.setLang) window.setLang(lang, catalog || {});
      document.querySelectorAll('select[data-lang-select]').forEach(function(s){ if (s.value !== lang) s.value = lang; });
    })
    .catch(function(){});
});

// Recurring poll that PAUSES while the tab is hidden and refreshes immediately when it
// becomes visible again. Most of our pollers hit SSH on a remote host every few seconds;
// a dashboard left open in a background tab would keep doing that work for nobody. This
// keeps identical freshness while you're looking at a page and does zero work when you're
// not. Returns the interval id (clearable). Use in place of setInterval for anything that
// fetches live data on a timer.
var _visPolls = {};   // interval id -> its visibilitychange listener, so stopPolling can undo both
// The sidebar's Updates entry (base.html): how many updates this viewer may see are waiting, asked after the
// page has painted (the server keeps the count a minute per viewer: routes/updates.py).
document.addEventListener('DOMContentLoaded', function(){
  var badge = document.getElementById('nav-updates-count');
  if (!badge) return;
  function count(){
    fetch((window.MOUNT || '') + '/api/updates/count', {cache: 'no-store'}).then(function(r){ return r.json(); })
      .then(function(d){ var n = d && typeof d.count === 'number' ? d.count : 0; badge.textContent = n ? String(n) : ''; badge.hidden = !n; })
      .catch(function(){});
  }
  count();
  if (window.pollWhenVisible) window.pollWhenVisible(count, 10 * 60 * 1000);
});
window.pollWhenVisible = function(fn, intervalMs){
  // The catch-up on focus is THROTTLED, and the listener can be removed. Unthrottled, the interval
  // argument meant nothing on that path: nags.js registers osUpdatesNagCheck at one hour and
  // rebootNagCheck at ten minutes, and rebootNagCheck hits /api/remote/<id>/reboot-required, which
  // is an SSH command — so alt-tabbing between the panel and a terminal cost one SSH round trip
  // per switch. Measured: ten focus events on a one-HOUR poll ran the work ten times. And the
  // returned id could not stop it, because clearInterval leaves the listener behind and the
  // listener was unreachable; five more focuses still ran after clearInterval.
  // `last` starts at registration, not 0: every caller has just loaded what it polls (or the poll
  // has nothing to show yet), and from 0 the first return to the tab ran every poll again at once,
  // the server page's 2.4 s player query included, seconds after the page had run them.
  var last = Date.now();
  var gap = Math.min(intervalMs, 60000);
  function run(){ last = Date.now(); try { fn(); } catch(e){} }
  var id = setInterval(function(){ if(!document.hidden) run(); }, intervalMs);
  function onVis(){ if(!document.hidden && Date.now() - last >= gap) run(); }
  document.addEventListener('visibilitychange', onVis);
  // setInterval returns a NUMBER, so the teardown cannot hang off the id — it goes in a registry
  // keyed by it. Existing callers keep passing the id to clearInterval and are unaffected; they
  // just leave the listener behind, which is what stopPolling exists to finish.
  _visPolls[id] = onVis;
  return id;
};

// Stop a pollWhenVisible poll COMPLETELY: the interval and its focus catch-up.
window.stopPolling = function(id){
  clearInterval(id);
  if (_visPolls[id]) { document.removeEventListener('visibilitychange', _visPolls[id]); delete _visPolls[id]; }
};

// "3h ago" for a unix timestamp. Shared: the backups list and the OS Updates card both say when
// something last happened, and a second copy of this would drift from the first.
window.agoText = function(epoch){
  var s = Math.max(0, Math.floor(Date.now()/1000 - epoch));
  if(s < 60) return t('just now');   // a tf value is never translated: the caller's sentence takes it as is
  if(s < 3600) return tf('{n}m ago', {n: Math.floor(s/60)});
  if(s < 86400) return tf('{n}h ago', {n: Math.floor(s/3600)});
  return tf('{n}d ago', {n: Math.floor(s/86400)});
};

// Render server timestamps (stored UTC, emitted as <span class="localtime" data-utc="…Z">)
// in the VIEWER's own timezone, with the exact UTC value on hover. Idempotent, so it's
// safe to call again after AJAX inserts more. Runs on load.
window.localizeTimes = function(root){
  (root || document).querySelectorAll('.localtime[data-utc]').forEach(function(el){
    if(el.dataset.localized) return;
    var d = new Date(el.getAttribute('data-utc'));
    if(Number.isNaN(d.getTime())) return;
    el.title = el.textContent;                 // keep the UTC value as a tooltip
    el.textContent = d.toLocaleString();       // show local time
    el.dataset.localized = '1';
  });
};
document.addEventListener('DOMContentLoaded', function(){ window.localizeTimes(); });

// Global toast — a notification pops at the TOP-CENTRE (hard to miss on a wide monitor, where a
// bottom-right corner is easy to overlook), then fades. window.toast(message, 'success'|'danger'|'info').
window.toast = function(msg, kind){
  var c = document.getElementById('toast-area');
  // The area is centred by margin across the full width, not by left:50% + translateX(-50%). A
  // fixed box placed at left:50% shrink-wraps into the half of the viewport right of centre, so
  // the max-width below never applied: measured at 375px every toast was 188px wide (x 94..281),
  // and a translated lockout refusal stood 257px tall over the header for seven seconds. The
  // area itself lets clicks through (it is now as wide as the cap, wider than a short toast);
  // each toast takes them back.
  if(!c){ c = document.createElement('div'); c.id = 'toast-area'; c.className = 'toast-area';
    document.body.appendChild(c); }
  // 'warning' is honoured: six call sites already passed it and silently got a blue info toast,
  // so a "this only half-worked" message looked like routine information.
  var KINDS = {success: 'check-circle-fill', danger: 'x-circle-fill',
               warning: 'exclamation-triangle-fill', info: 'info-circle-fill'};
  if (!KINDS[kind]) kind = 'info';
  var icon = KINDS[kind];
  var t = document.createElement('div');
  t.className = 'alert alert-' + kind + ' py-2 px-3 mb-0 panel-toast';
  // nosemgrep - icon is one of four literals from KINDS above; msg goes through escapeHtml.
  t.innerHTML = '<i class="bi bi-' + icon + '"></i> ' + escapeHtml(msg);
  c.appendChild(t);
  // Each toast owns its own timer (captured `t`). Errors linger longer so they're readable before
  // fading; success/info clear quicker.
  setTimeout(function(){ t.style.transition='opacity .4s'; t.style.opacity='0'; setTimeout(function(){ t.remove(); }, 400); },
             kind==='danger' ? 7000 : (kind==='warning' ? 6000 : 4000));
};

// Global styled confirm dialog — replaces the browser's native confirm() so confirmations stay
// in-app and look consistent. opts:
//   {title, icon, body (safe HTML — escape any dynamic text), confirmLabel, confirmClass, onConfirm}
// Extra gates:
//   requireText:  a string the user must TYPE exactly before Confirm enables (type-to-confirm).
//   requirePassword: true -> show a password field; Confirm passes its value to onConfirm and the
//                    dialog STAYS OPEN so the caller can verify server-side, then call api.close()
//                    on success, api.error('…') to re-prompt, or api.ready() to let Confirm be
//                    pressed again with the field kept. onConfirm(value, api).
//   requireLabel: label shown above the input.
//   requirePlaceholder: placeholder for the password field. Defaults to "Your account password",
//                    which is wrong for any gate that is not the account password (e.g. a backup
//                    passphrase), so those pass their own.
//   requireAutocomplete: the password field's autocomplete. Defaults to "current-password" (the
//                    account password); a gate asking for anything else passes "new-password", so a
//                    password manager does not fill the sign-in password into it.
//   bodyNode:     a DOM node to place in the body instead of text (interactive dialog content).
//                 NOTE: the overlay is REMOVED before onConfirm runs (see submit() below), so read
//                 any state out of the node you passed in — `body.querySelector(...)` — never via
//                 document.getElementById/querySelectorAll, which by then match nothing. Two
//                 upload dialogs got this wrong and their "Replace existing file" ticks silently
//                 did nothing. A detached node keeps its .checked, so the reference still works.
// Dismiss via Cancel / backdrop / Esc; only Confirm runs onConfirm.
// The typed-confirmation / password field, for confirmDialog ('' when the dialog has none). Each
// dialog's field has its own id: two dialogs can be open at once (the step-up password over the
// backup passphrase), and a shared id would point the top one's label at the field underneath.
// The dialog itself finds its field and message by data-cd, inside its own overlay.
function _cdInputHtml(opts){
  var inputHtml = '';
  if (opts.requireText || opts.requirePassword) {
    _cdInputHtml.n = (_cdInputHtml.n || 0) + 1;
    var id = 'cd-input-' + _cdInputHtml.n;
    inputHtml = '<div class="mb-3">'
      + (opts.requireLabel ? '<label class="form-label small" for="' + id + '">' + escapeHtml(opts.requireLabel) + '</label>' : '')
      + '<input type="' + (opts.requirePassword ? 'password' : 'text') + '" class="form-control" id="' + id + '" data-cd="input"'
      + (opts.requirePassword ? ' autocomplete="' + escapeHtml(opts.requireAutocomplete || 'current-password') + '" placeholder="' + escapeHtml(opts.requirePlaceholder || 'Your account password') + '"' : ' autocomplete="off" autocapitalize="off" spellcheck="false"') + '>'
      + '<div class="small text-danger mt-1" data-cd="err"></div>'
      + '</div>';
  }
  return inputHtml;
}
// Where the focus starts in a dialog without its own field: its body's first field, else Cancel.
function _cdFirst(ov, body){
  return (body && body.querySelector && body.querySelector('input:not([type="hidden"]):not([disabled]), select, textarea'))
    || ov.querySelector('[data-cd="cancel"]');
}
// The dialog's body from bodyText or bodyNode, for confirmDialog. (`body`, the raw-markup one, is
// already in place: it is part of the dialog's markup.)
function _cdFillBody(ov, opts){
  // Plain-text body: assign via textContent (never innerHTML) so a caller may pass untrusted
  // text (e.g. a form's data-confirm value) with zero HTML-injection risk.
  if (opts.bodyText != null) { var _cb = ov.querySelector('[data-cd-body]'); if (_cb) _cb.textContent = opts.bodyText; }
  // bodyNode: an already-built DOM node (e.g. a list of checkboxes). Appended, never serialised, so
  // a caller that needs interactive content in the dialog does not have to reach for `body` (raw
  // HTML) and hand-escape user-authored text into it.
  if (opts.bodyNode) {
    var _cn = ov.querySelector('[data-cd-body]');
    if (_cn) {
      _cn.textContent = '';
      // Cap and scroll it: the overlay is a centred fixed flex box, so content taller than the
      // viewport overflows BOTH edges with no scrollbar — putting Confirm out of reach entirely.
      _cn.classList.remove('pre-line');
      _cn.classList.add('cd-body-node');
      _cn.appendChild(opts.bodyNode);
    }
  }
}
// Confirm stays disabled until the typed text matches (requireText) or a password is entered
// (requirePassword), for confirmDialog.
function _cdGateConfirm(opts, input, okBtn, errEl){
  if (opts.requireText) {
    okBtn.disabled = true;
    input.addEventListener('input', function(){ okBtn.disabled = (input.value !== opts.requireText); });
  } else if (opts.requirePassword) {
    okBtn.disabled = true;
    input.addEventListener('input', function(){ okBtn.disabled = !input.value; if(errEl) errEl.style.display='none'; });
  }
}
// Where a dialog goes: inside the open Bootstrap modal when there is one, else the page. A shown
// modal traps focus (Bootstrap's FocusTrap): a dialog outside it never keeps focus, so its field
// (a typed name, the step-up password) could not be typed into over the Databases manager or the
// Hosts page's Tailscale setup. Inside the modal it is within the trap. The overlay is
// position: fixed, and .modal has no transform, so it still covers the whole screen.
function _cdHost(){
  var open = document.querySelectorAll('.modal.show');
  return open.length ? open[open.length - 1] : document.body;
}
// What a dialog drawn as an overlay owes the keyboard and a screen reader (the WAI-ARIA dialog pattern): its role and
// its name (the card's header), the focus moved to `first` and kept inside by Tab, Escape to `leave`, and the focus
// back where it was once it is closed. `ov` is the overlay, already in the page, its card inside. Returns close().
window.dialogShell = function(ov, leave, first){
  var back = document.activeElement, card = ov.querySelector('.card'), head = ov.querySelector('.card-header');
  window.dialogShell.n = (window.dialogShell.n || 0) + 1;
  if (card) { card.setAttribute('role', 'dialog'); card.setAttribute('aria-modal', 'true'); }
  if (card && head) { head.id = 'dlg-head-' + window.dialogShell.n; card.setAttribute('aria-labelledby', head.id); }
  function onKey(e){ if(e.key === 'Escape') leave(); }
  document.addEventListener('keydown', onKey);
  // Escape closes this dialog only: inside a Bootstrap modal the key would also reach the modal,
  // which closes itself on it (and with it whatever was typed there).
  ov.addEventListener('keydown', function(e){
    if (e.key === 'Escape') { e.stopPropagation(); leave(); }
    if (e.key === 'Tab') _dlgTab(ov, e);
  });
  if (first && first.focus) first.focus();
  return function(){
    ov.remove();
    document.removeEventListener('keydown', onKey);
    var now = document.activeElement;
    if (back && back.isConnected && back.focus && (!now || now === document.body)) back.focus();
  };
};
// Tab from the last control of a dialog goes to its first, and Shift+Tab the other way.
function _dlgTab(ov, e){
  var all = Array.prototype.filter.call(ov.querySelectorAll('a[href], button, input, select, textarea, summary, [tabindex="0"]'),
                                        function(x){ return !x.disabled && x.offsetParent !== null; });
  if (!all.length) return;
  var end = e.shiftKey ? all[0] : all[all.length - 1];
  if (document.activeElement !== end) return;
  e.preventDefault();
  (e.shiftKey ? all[all.length - 1] : all[0]).focus();
}
// go(), after asking first when `dirty`: what is about to be replaced holds edits nobody saved.
window.discardFirst = function(dirty, go){
  if (!dirty) { go(); return; }
  window.confirmDialog({title: t('Discard unsaved changes?'), icon: 'exclamation-triangle', confirmClass: 'btn-danger',
    confirmLabel: t('Discard'), bodyText: t('The open file has changes that were not saved.'), onConfirm: go});
};
window.confirmDialog = function(opts){
  opts = opts || {};
  var inputHtml = _cdInputHtml(opts);
  var ov = document.createElement('div');
  ov.className = 'dialog-overlay';
  // nosemgrep - static markup; every interpolation is escapeHtml'd, and opts.body is documented
  // as trusted markup (both callers escape their one dynamic value; a test now enforces that).
  ov.innerHTML = '<div class="card dialog-card">'  // nosemgrep
    + '<div class="card-header"><i class="bi bi-' + escapeHtml(opts.icon || 'question-circle') + '"></i> ' + escapeHtml(opts.title || 'Confirm') + '</div>'
    + '<div class="card-body">'
    + '<p class="mb-3 pre-line" data-cd-body>' + (opts.body || '') + '</p>'
    + inputHtml
    + '<div class="d-flex justify-content-end gap-2">'
    + '<button class="btn btn-outline-secondary" data-cd="cancel">Cancel</button>'
    + '<button class="btn ' + escapeHtml(opts.confirmClass || 'btn-primary') + '" data-cd="ok">' + escapeHtml(opts.confirmLabel || 'Confirm') + '</button>'
    + '</div></div></div>';
  _cdHost().appendChild(ov);
  _cdFillBody(ov, opts);
  var input = ov.querySelector('[data-cd="input"]'), okBtn = ov.querySelector('[data-cd="ok"]'),
      errEl = ov.querySelector('[data-cd="err"]'), okHtml = okBtn.innerHTML, okText = okBtn.textContent;
  // Hidden until api.error shows it (display ''): set through the CSSOM, as a style attribute in
  // the markup above would be refused by the page policy.
  if (errEl) errEl.style.display = 'none';
  var closed = false, shut;
  function close(){ closed = true; shut(); }
  // Cancel, Escape or a click beside the card: closed without confirming (opts.onCancel, once).
  function dismiss(){ if(closed) return; close(); if(opts.onCancel) opts.onCancel(); }
  // A dialog with a field of its own focuses it below; else its body's first field, else Cancel.
  shut = window.dialogShell(ov, dismiss, input ? null : _cdFirst(ov, opts.bodyNode));
  var api = {
    close: close,
    // nosemgrep - okHtml is this button's OWN markup, captured above; the message uses textContent.
    // `keep`: what was typed was not judged (no answer came), so it stays in the field.
    error: function(m, keep){ if(errEl){ errEl.textContent = m || (window.t ? t('Incorrect.') : 'Incorrect.'); errEl.style.display=''; } okBtn.disabled=false; okBtn.innerHTML=okHtml; if(input){ if(!keep) input.value=''; input.focus(); } },
    busy: function(){ okBtn.disabled=true; okBtn.innerHTML='<span class="spinner-border spinner-border-sm"></span>'; },
    // Back to ready with what was typed kept: for a caller whose own step was abandoned (a password
    // dialog on top of this one, cancelled), so Confirm can be pressed again. error() clears the field.
    // The label is plain text (escaped into the markup above), so it goes back as text.
    ready: function(){ okBtn.disabled = !!(input && !input.value); okBtn.textContent = okText; }
  };
  _cdGateConfirm(opts, input, okBtn, errEl);
  function submit(){
    if (okBtn.disabled) return;
    var val = input ? input.value : undefined;
    if (opts.requirePassword) { api.busy(); if(opts.onConfirm) opts.onConfirm(val, api); return; } // caller closes/errors
    close(); if (opts.onConfirm) opts.onConfirm(val, api);
  }
  okBtn.onclick = submit;
  ov.querySelector('[data-cd="cancel"]').onclick = dismiss;
  ov.addEventListener('click', function(e){ if(e.target === ov) dismiss(); });
  if (input) {
    input.addEventListener('keydown', function(e){ if(e.key === 'Enter'){ e.preventDefault(); submit(); } });
    setTimeout(function(){ input.focus(); }, 50);
  }
};

// ── SPA-style forms: submit without a full-page reload ─────────────────────────────────────
// Any <form class="ajax-form"> is submitted via fetch instead of a browser navigation. On success
// it toasts the server's message, closes an enclosing modal, resets the form, and re-renders the
// list section named by data-ajax-refresh (a CSS selector) by re-fetching THIS page and swapping
// just that container — so page scripts/delegated listeners keep working and nothing reloads.
// Optional attributes: data-confirm (+ -title/-icon/-class/-label) shows the styled confirm first;
// data-ajax-after names a window function to run after the section refreshes (e.g. re-arm pollers).
window.refreshSection = function(sel, afterName){
  fetch(location.href, { headers: { 'X-Requested-With': 'XMLHttpRequest' }, cache: 'no-store' })
    .then(function(r){ return r.text(); })
    .then(function(html){
      var doc = new DOMParser().parseFromString(html, 'text/html');
      var fresh = doc.querySelector(sel), cur = document.querySelector(sel);
      // nosemgrep - a fragment of THIS panel's own server-rendered page (Jinja autoescapes),
      // re-parsed same-origin to refresh one region in place.
      if (fresh && cur) cur.innerHTML = fresh.innerHTML;  // nosemgrep
      if (cur) _sectionSwapped(cur);
      // nosemgrep - the delegated dispatcher this whole UI is built on: afterName comes from a
      // data- attribute in our own template, and _actionFn is the contract.
      var afterFn = afterName ? _actionFn(afterName) : null;
      if (afterFn) { try { afterFn(); } catch(e){} }  // nosemgrep
    }).catch(function(){});
};
// What a section swapped in from the server needs before its after-hook runs (refreshSection).
function _sectionSwapped(cur){
  // The swapped-in markup is what the SERVER rendered, POST forms with their own tokens. Its
  // timestamps arrive as the server's UTC text. localizeTimes ran once, on load, so
  // after an in-place refresh (saving a user) the whole Last login column switched to UTC.
  if (window.localizeTimes) window.localizeTimes(cur);
  // ...and an element marked data-start-hidden arrives with the mark, which start_hidden.js
  // converts to an inline display on load only: convert the swapped-in region the same way,
  // before the after-hook shows or hides one (#srv-none in the dashboard's cards, the GMod
  // content option). Left as the mark, CSS keeps it hidden and display '' cannot show it.
  if (window.applyStartHidden) window.applyStartHidden(cur);
  // ...and a fold the viewer closed arrives drawn open again (fold_memory.js): put it back as they left it.
  if (window.restoreFolds) window.restoreFolds(cur);
}
// Whether `form` carries a token the server rendered into it. Only a template's form does: markup
// injected into a page cannot know the token, and an ajax form is sent with the fetch wrapper's
// header, which would make any injected <form class="ajax-form"> a CSRF-valid request on a click.
// A field holding a wrong value is refused by the server, which reads the form's field first.
function _serverForm(form){
  var t = form && form.querySelector ? form.querySelector('input[name="csrf_token"]') : null;
  return !!(t && t.value);
}
function _submitAjaxForm(form){
  if (!_serverForm(form)) return;
  var btn = form.querySelector('[type="submit"]'), orig = btn ? btn.innerHTML : '';
  // nosemgrep - a static spinner in, and the button's own saved markup back out on restore.
  if (btn){ btn.disabled = true; btn.innerHTML = '<span class="spinner-border spinner-border-sm"></span>'; }
  var restore = function(){ if (btn){ btn.disabled = false; btn.innerHTML = orig; } };  // nosemgrep
  fetch(form.action || location.href,
        { method: (form.getAttribute('method') || 'POST').toUpperCase(), body: new FormData(form) })
    .then(function(r){
      // A form endpoint that answers with a PAGE — a permission redirect, or the login page after
      // the session expired — is a failure. Parsing that as JSON fails, and the old fallback
      // returned {} … whose `.success !== false` is true, so a refused action rendered a green
      // success toast. Treat a followed redirect or a non-JSON body as the failure it is.
      var ct = r.headers.get('content-type') || '';
      if (r.redirected || ct.indexOf('application/json') === -1) {
        return { status: r.status, d: { success: false,
                 message: r.redirected ? 'Not permitted, or your session expired.'
                                       : 'The server sent an unexpected response.' } };
      }
      return r.json().then(function(d){ return { status: r.status, d: d || {} }; })
                     .catch(function(){ return { status: r.status,
                              d: { success: false, message: 'The server sent an unexpected response.' } }; });
    })
    .then(function(res){
      restore();
      if (res.status >= 200 && res.status < 300 && res.d.success !== false){
        _ajaxFormSucceeded(form, res);
      } else if (window.toast) {
        toast(res.d.message || 'Action failed', 'danger');
      }
    })
    .catch(function(){ restore(); if (window.toast) toast('Request failed', 'danger'); });
}
// A form the server accepted: toast, reset, then refresh the section and run the after-hook -
// once its modal has fully closed, when it sits in one.
// `go`: the server's next page for a success (Add Remote's "existing server" goes on to its scan).
// A path on this panel only — never another origin, nor a protocol-relative "//host". Tested with
// tab, CR and LF taken out, as the URL parser takes them out: "/\t/evil.example" passed the test
// raw and location.assign read it as "//evil.example".
function _r11c_goPath(go){
  if (typeof go !== 'string') return null;
  go = go.replace(/[\t\n\r]/g, '');
  return /^\/(?![\/\\])/.test(go) ? go : null;
}
function _ajaxFormSucceeded(form, res){
  var go = _r11c_goPath(res.d.go);
  if (go) { location.assign(go); return; }
  if (window.toast && res.d.message) toast(res.d.message, 'success');
  if (form.getAttribute('data-ajax-reset') !== 'off' && form.reset) form.reset();
  var sel = form.getAttribute('data-ajax-refresh');
  var after = form.getAttribute('data-ajax-after');
  // A response can carry a freshly minted secret (a generated password) for the page to show
  // once. It rides along with the refresh rather than being shown straight away: opening a
  // second modal while the first is still hiding leaves Bootstrap stripping `modal-open` off
  // the body and stranding both backdrops over the new one — the password is on the page,
  // behind two grey sheets, which is the same as losing it.
  var cred = res.d.credential;
  var doRefresh = function(){
    // data-ajax-after runs whether or not there is a section to swap. It used to be handed
    // ONLY to refreshSection, so a form with an after-hook and no data-ajax-refresh — the
    // install form, deliberately, because the list it would refresh lives on another page —
    // quietly never ran it. A data- attribute that is silently ignored in one configuration
    // is a trap, not a feature.
    // Through _actionFn, as refreshSection's own after-hook is: called straight off window[after],
    // this path ran a denied name (sessionExpired) or a native function, which the guard at the top
    // of this file exists to refuse.
    if (sel) window.refreshSection(sel, after);
    else if (after) { var afterFn = _actionFn(after); if (afterFn) { try { afterFn(); } catch(e){} } }
    if (cred && typeof window.showCredential === 'function'){
      try { window.showCredential(cred); } catch(e){}
    }
  };
  var modal = form.closest('.modal');
  if (modal && window.bootstrap){
    // Wait for the modal to FULLY hide (Bootstrap removes its backdrop) before swapping the
    // section DOM — destroying the modal mid-animation would strand a grey backdrop overlay.
    var mi = bootstrap.Modal.getInstance(modal) || bootstrap.Modal.getOrCreateInstance(modal);
    modal.addEventListener('hidden.bs.modal', function _h(){
      modal.removeEventListener('hidden.bs.modal', _h); doRefresh();
    });
    mi.hide();
  } else {
    doRefresh();
  }
}
// A form posting to a step_up_required route carries data-step-up (and data-step-up-totp="1" when the
// account has 2FA): a sign-in past the confirmation window confirms the password in a dialog first
// (step_up_form.js's window.stepUpThen), so what was typed is sent, not lost on the confirm page.
function _ajaxStepUp(form){
  var go = function(){ _submitAjaxForm(form); };
  if (!form.hasAttribute('data-step-up') || !window.stepUpThen) { go(); return; }
  // A form with fields to fill in (Add user, Edit group) gets the form-save words: what was typed is
  // kept, and the button saves. A button-only form (Delete, Revoke) is an action and gets its words.
  var typed = !!form.querySelector('input:not([type="hidden"]):not([type="submit"]):not([type="button"]), select, textarea');
  window.stepUpThen(go, form.getAttribute('data-step-up-totp') === '1', null, typed);
}
window.ajaxForm = function(form){
  var msg = form.getAttribute('data-confirm');
  if (msg){
    confirmDialog({
      title: form.getAttribute('data-confirm-title') || 'Confirm',
      icon: form.getAttribute('data-confirm-icon') || 'question-circle',
      confirmClass: form.getAttribute('data-confirm-class') || 'btn-primary',
      confirmLabel: form.getAttribute('data-confirm-label') || 'Confirm',
      bodyText: msg,   // data-confirm rendered via textContent — safe for any name, no HTML sink
      onConfirm: function(){ _ajaxStepUp(form); }
    });
  } else {
    _ajaxStepUp(form);
  }
  return false;   // always prevent the native submit
};
// Delegate: any form.ajax-form submits through ajaxForm without needing an inline onsubmit.
document.addEventListener('submit', function(e){
  var f = e.target;
  if (f && f.classList && f.classList.contains('ajax-form')){ e.preventDefault(); window.ajaxForm(f); }
}, true);

// ── CSP-safe event delegation ──────────────────────────────────────────────────────────────
// A strict Content-Security-Policy (script-src has no 'unsafe-inline') blocks inline on* handlers,
// so every handler is declared with data attributes instead and dispatched here:
//   data-action="funcName"   a GLOBAL function to call (comes only from our own templates)
//   data-args='[...]'         optional JSON args; "@self" -> the element, "@event" -> the event
//   data-on="change"          optional event type (default "click")
//   data-prevent (attr)       call event.preventDefault() (e.g. an <a> that shouldn't navigate)
// The call mirrors inline-handler semantics — foo() runs as foo(), foo(this) as foo(element).
// If the function returns false, the default is prevented too (like `onclick="…;return false"`).
window._noop = function(){};                    // for handlers that were only `return false`
// `action` and `on` are literals written in our own templates/scripts; `args` carries VALUES —
// a host name, an IP, a jail, a filename — so it is the half that needs escaping.
//
// & BEFORE ': the attribute is single-quoted, so a literal ' has to become &#39; — but the HTML
// parser decodes entities in attribute values, so a value containing the TEXT "&#39;" decoded to a
// real quote and closed the attribute early, injecting whatever followed as further attributes on
// the tag. Escaping & first (and only then ') means an ampersand in a value round-trips as data
// instead of as the start of an entity. Order matters: & last would re-escape the & of &#39;.
// The quote is matched as /\x27/, the same character: a bare ' inside a regex literal is read by
// Lizard (Codacy's complexity analyser) as a string opening, and it then took the next 325 lines
// for one function.
window._da = function(action, args, on){        // build the attributes from JS that generates HTML
  var s = ' data-action="' + action + '"';
  if (args && args.length){
    s += " data-args='"
       + JSON.stringify(args).replace(/&/g, '&amp;').replace(/\x27/g, '&#39;')
       + "'";
  }
  if (on){ s += ' data-on="' + on + '"'; }
  return s;
};
// Global wrappers so method-calls / statements that used to sit in inline handlers can be reached
// by name from the data-action dispatcher (window[name] must be a function).
window._uproAttach = function(){ if (window.UPro) UPro.attach(); };
window._uproDetach = function(){ if (window.UPro) UPro.detach(); };
window._uproService = function(name, action){ if (window.UPro) UPro.service(name, action); };
window._clickUpload = function(){ var i = document.getElementById('upload-input'); if (i) i.click(); };
// Best-effort copy: if the clipboard refuses, the value is still on screen to copy by hand.
window._copyDataU = function(el){ var u = el && el.dataset ? el.dataset.u : ''; if (window.copyText) copyText(u, 'Copied'); else if (navigator.clipboard) navigator.clipboard.writeText(u).catch(function(){ /* see above */ }); };
window._showTsKeyAdv = function(){ var e = document.getElementById('ts-key-adv'); if (e) e.style.display = 'block'; return false; };
window._sayOnEnter = function(e){ if (e && e.key === 'Enter'){ e.preventDefault(); if (window.announceSay) announceSay(); } };
window._acctSignOutAll = function(){
  confirmDialog({title:'Sign out everywhere else', icon:'box-arrow-right', confirmClass:'btn-danger',
    confirmLabel:'Sign out other devices',
    bodyText:'Sign out every OTHER device signed in to this account? This one stays signed in.',
    onConfirm:function(){ var f = document.getElementById('revoke-sessions-form');
      // A native POST: no fetch wrapper, so the hidden field is the only token there is.
      if (f) { window.ensureCsrfFields(f); f.submit(); } }});
};
(function(){
  function fire(el, e){
    var fn = _actionFn(el.getAttribute('data-action'));
    if (!fn) return;
    var args = [];
    var raw = el.getAttribute('data-args');
    if (raw){ try { args = JSON.parse(raw); } catch (_e){ args = []; } }
    args = args.map(function(a){ return a === '@self' ? el : (a === '@event' ? e : a); });
    var ret = fn.apply(null, args);
    if (ret === false || el.hasAttribute('data-prevent')){ if (e.cancelable) e.preventDefault(); }
  }
  ['click', 'change', 'submit', 'input', 'keydown'].forEach(function(type){
    document.addEventListener(type, function(e){
      var el = (e.target && e.target.closest) ? e.target.closest('[data-action]') : null;
      if (!el) return;
      if ((el.getAttribute('data-on') || 'click') !== type) return;
      fire(el, e);
    }, false);
  });
})();

// Copy text to the clipboard and confirm with a toast. Falls back to execCommand
// on non-secure contexts.
// Track the cursor so feedback can pop right where the user clicked (a bottom-right
// toast is easy to miss on big screens).
window._cursor = { x: 0, y: 0 };
document.addEventListener('mousemove', function(e){ window._cursor.x = e.clientX; window._cursor.y = e.clientY; }, { passive: true });

// A small label that pops next to the cursor, floats up, and fades — for quick
// confirmations like "Copied!".
window.cursorFlash = function(msg, kind){
  var bg = kind === 'danger' ? '#f85149' : (kind === 'info' ? '#58a6ff' : '#3fb950');
  var el = document.createElement('div');
  el.textContent = msg;
  el.className = 'cursor-flash';
  // The position and colour vary, so they go through the CSSOM (the page policy refuses a style attribute).
  el.style.left = (window._cursor.x + 12) + 'px';
  el.style.top = (window._cursor.y - 10) + 'px';
  el.style.background = bg;
  document.body.appendChild(el);
  // Hold it fully visible for a beat, THEN float up and fade — so it's not missed.
  setTimeout(function(){ el.style.transform = 'translateY(-18px)'; el.style.opacity = '0'; }, 850);
  setTimeout(function(){ el.remove(); }, 1500);
};

// ── Layout edit mode ────────────────────────────────────────────────────────────────────────────
// Reordering controls are hidden until you ask for them. Kept in sessionStorage because hiding a
// panel and restoring it reloads the page (a hidden panel is not rendered, so only the server has
// its markup) — without this, restoring one would kick you out of edit mode mid-rearrange.
window.layoutEditOn = function(){
  try { return sessionStorage.getItem('layoutEdit') === '1'; } catch (e) { return false; }
};
window.applyLayoutEdit = function(){
  var on = window.layoutEditOn();
  document.body.classList.toggle('layout-edit', on);
  document.querySelectorAll('[data-action="toggleLayoutEdit"]').forEach(function(btn){
    btn.setAttribute('aria-pressed', on ? 'true' : 'false');
    btn.classList.toggle('active', on);
    var label = btn.querySelector('[data-edit-label]');
    // English: the page's translator says it in the viewer's language. Written already translated
    // it was stored as the label's English, so a live switch left "Personalizar" on an English page
    // (and "Done" shares its French with "Complete", so it could not even be looked back up).
    if (label) label.textContent = on ? 'Done' : 'Customise';
  });
};
window.toggleLayoutEdit = function(){
  try { sessionStorage.setItem('layoutEdit', window.layoutEditOn() ? '0' : '1'); } catch (e) {}
  window.applyLayoutEdit();
};
document.addEventListener('DOMContentLoaded', function(){ window.applyLayoutEdit(); });

// ── Drag-to-reorder ─────────────────────────────────────────────────────────────────────────────
// POINTER events, not HTML5 drag-and-drop: HTML5 DnD emits nothing at all on touch, and its drop
// targets behave badly inside the horizontally-scrolling .table-responsive wrappers the server lists
// live in. Pointer events are one code path for mouse, touch and pen.
//
// This only reorders the DOM and then calls back — persistence and server-side rendering stay with
// the page, which is what keeps a dragged order surviving the innerHTML swaps that refreshSection
// performs on a poll. The arrow buttons remain the keyboard and screen-reader path; dragging is an
// addition, never the only way to reorder.
//
// makeSortable(container, {itemSelector, handleSelector, axis, onDrop})
window.makeSortable = function(container, opts){
  if (!container || container._sortableBound) return;
  container._sortableBound = true;
  // Marked so NESTED sortables can tell whose gesture a handle belongs to. On the dashboard
  // #server-cards contains each host's tbody, and both are sortable: without this, one pointerdown
  // on a row handle starts BOTH drags — the row reorders and its whole host card moves with it.
  container.setAttribute('data-sortable', '');
  opts = opts || {};
  var ITEM = opts.itemSelector || '[data-panel]';
  var HANDLE = opts.handleSelector || '[data-drag-handle]';
  var horizontal = opts.axis === 'x';
  var dragging = null, startX = 0, startY = 0, moved = false;

  function items(){
    return Array.prototype.slice.call(container.querySelectorAll(':scope > ' + ITEM));
  }

  function onDown(ev){
    // Primary button / single touch only, and only from a handle — so a click on a button inside a
    // panel is never swallowed by the drag.
    if (ev.button !== undefined && ev.button !== 0) return;
    var handle = ev.target.closest(HANDLE);
    if (!handle || !container.contains(handle)) return;
    // The INNERMOST sortable owns the gesture. Without this the outer container also matches,
    // because a row's handle is a descendant of both it and #server-cards.
    if (handle.closest('[data-sortable]') !== container) return;
    var item = handle.closest(ITEM);
    if (!item || item.parentNode !== container) return;
    dragging = item; moved = false;
    startX = ev.clientX; startY = ev.clientY;
    handle.setPointerCapture(ev.pointerId);
    handle._sortRelease = function(){ try { handle.releasePointerCapture(ev.pointerId); } catch (e) {} };
    handle.addEventListener('pointermove', onMove);
    handle.addEventListener('pointerup', onUp);
    handle.addEventListener('pointercancel', onUp);
    ev.preventDefault();          // no text selection / native image drag while reordering
  }

  function onMove(ev){
    if (!dragging) return;
    if (!leftDeadZone(ev)) return;
    // Reorder only when the pointer passes a neighbour's MIDPOINT — a handful of DOM moves per drag
    // rather than one per frame. That matters here: the i18n MutationObserver re-walks every
    // inserted subtree, so moving the node per frame would translate the whole panel each time.
    var sibs = items();
    for (var i = 0; i < sibs.length; i++){
      if (passedSibling(ev, sibs, i)) break;
    }
  }

  // A 4px dead zone, so a slightly shaky click is still a click. False while the pointer is still
  // inside it; the first move out of it starts the drag.
  function leftDeadZone(ev){
    if (!moved && Math.abs(ev.clientX - startX) < 4 && Math.abs(ev.clientY - startY) < 4) return false;
    if (!moved){ moved = true; dragging.classList.add('sort-dragging'); document.body.classList.add('sort-active'); }
    return true;
  }

  // Move the dragged item past sibs[i] if the pointer has crossed that sibling's midpoint. True
  // when it moved, which ends this pointermove.
  function passedSibling(ev, sibs, i){
    var el = sibs[i];
    var r = dropRect(ev, el);
    if (!r) return false;
    var mid = horizontal ? r.left + r.width / 2 : r.top + r.height / 2;
    var pos = horizontal ? ev.clientX : ev.clientY;
    var before = sibs.indexOf(dragging) > i;
    if ((before && pos < mid) || (!before && pos > mid)){
      container.insertBefore(dragging, before ? el : el.nextSibling);
      return true;
    }
    return false;
  }

  // el's rect when it can take the drop, or null when it cannot.
  function dropRect(ev, el){
    // Skip anything not actually rendered. A display:none sibling (a row hidden by the search or
    // tag filter) reports an ALL-ZERO rect, so its midpoint is 0 and "pointer past it" is true for
    // every position on screen — it would swallow the very first pointermove as a drop target.
    if (el === dragging || !el.getClientRects().length) return null;
    var r = el.getBoundingClientRect();
    // On a wrapping grid (the stat tiles are row-cols-2 on phones) an x-axis compare alone matches
    // tiles on OTHER rows, whose x ranges overlap. Require the pointer to be within this
    // candidate's row before applying the horizontal test.
    if (horizontal && (ev.clientY < r.top || ev.clientY > r.bottom)) return null;
    return r;
  }

  function onUp(ev){
    var handle = ev.currentTarget;
    handle.removeEventListener('pointermove', onMove);
    handle.removeEventListener('pointerup', onUp);
    handle.removeEventListener('pointercancel', onUp);
    if (handle._sortRelease) handle._sortRelease();
    if (dragging) dragging.classList.remove('sort-dragging');
    document.body.classList.remove('sort-active');
    var didMove = moved;
    dragging = null; moved = false;
    if (didMove && opts.onDrop) opts.onDrop();
  }

  container.addEventListener('pointerdown', onDown);
};

// An answer that comes back after the page moved on (another host's dialog, another range, another
// database) belongs to what was there when it was asked. `read` answers what the page is on now; take
// the guard before the request and drop, or say elsewhere, an answer it no longer holds for.
window.stillOn = function(read){ var was = read(); return function(){ return read() === was; }; };

window.copyText = function(text, label){
  // "Copied" only when it was: a value shown once is closed on that word, and the clipboard still held the old one.
  function done(ok){
    if(ok) window.cursorFlash('✓ ' + (label || 'Copied'), 'success');
    else window.toast(t('Not copied: this browser refused. Select the text and copy it yourself.'), 'danger');
  }
  function fallback(){
    var ta=document.createElement('textarea'), ok=false, was=document.activeElement;
    ta.value=text; ta.className='copy-offscreen';
    // Inside the open dialog, if there is one: it takes the focus back from anything outside it, and an
    // empty selection was then "copied".
    var open=document.querySelectorAll('.modal.show');
    (open[open.length - 1] || document.body).appendChild(ta);
    try { ta.select(); ok=document.execCommand('copy'); } catch(e){ ok=false; }
    ta.remove();
    if(was && was.focus) was.focus();
    return ok;
  }
  if(navigator.clipboard && navigator.clipboard.writeText){
    navigator.clipboard.writeText(text).then(function(){ done(true); }, function(){ done(fallback()); });
  } else done(fallback());
};

// One-click "Join" links use steam://connect/… which launches the game on a
// desktop that has Steam. On a phone there's no client to hand off to, so the
// link silently dies (or pops an ugly "no app found" dialog). On touch devices
// we intercept it, copy the ip:port instead, and tell the user to paste it into
// their game — the phone is for managing, the actual joining happens elsewhere.
// `pointer: coarse` — the POINTER, not the capability. maxTouchPoints > 0 is true on every
// touchscreen Windows laptop, Surface and touch-enabled Chromebook, machines that do have Steam:
// clicking Join with a mouse there never launched steam://connect/…, it copied the address and
// toasted instead, and the href was cancelled so there was no way to get the real link. A hybrid
// device with a mouse reports `pointer: fine` and keeps the hand-off.
window.__isTouch = (window.matchMedia && window.matchMedia('(pointer: coarse)').matches)
  || (!window.matchMedia && (('ontouchstart' in window) || (navigator.maxTouchPoints || 0) > 0));
document.addEventListener('click', function(ev){
  var j = ev.target.closest && ev.target.closest('.join-link');
  if(!j || !window.__isTouch) return;
  var addr = j.getAttribute('data-addr');
  if(!addr) return;
  ev.preventDefault();
  if(window.copyText) window.copyText(addr, tf('Copied {text} — paste it in your game to join', {text: addr}));
});

// ── Ubuntu Pro widget (shared by the Panel Server & Remote Manage pages) ──
// Attaches to a host by its remote id (the panel host uses its own local remote
// id). Renders status, attach form, per-service enable/disable, and detach.
window.UPro = (function(){
  var HOST = null, EL = null;
  function e(s){ return String(s==null?'':s).replace(/[&<>\x22\x27]/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];}); }
  function msg(t, kind){ var m=document.getElementById('upro-msg'); if(m){ m.textContent=t; m.className='small mt-2 '+(kind==='success'?'text-success':(kind==='danger'?'text-danger':'text-secondary')); } }
  function attachForm(){
    return '<div class="input-group input-group-sm maxw-540">'
      + '<input type="text" id="upro-token" class="form-control" placeholder="Ubuntu Pro token (e.g. C1a…)" autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false">'
      + '<button class="btn btn-success"' + _da('_uproAttach') + '><i class="bi bi-shield-check"></i> Attach</button></div>';
  }
  // The dashboard link, markup tfHtml puts into "Get a token at {link}." as it is.
  var UPRO_LINK = {html: '<a href="https://ubuntu.com/pro/dashboard" target="_blank" rel="noopener noreferrer">ubuntu.com/pro/dashboard</a>'};
  function render(d){
    if(!EL) return;
    // "could not read" before "not attached". The route used to answer a failed read as
    // installed:false, so this branch offered an Attach form and the words "Not attached" about a
    // host nobody had managed to ask — and that answer was persisted and served for a day.
    // `unreachable` belongs in the SAME branch: _unreachable() answers a host that is off or
    // rebooting with 200 {success:false, unreachable:true} — deliberately, so the UI can say so —
    // and that object has no `installed` key at all, so it fell through both tests below and
    // painted "Not attached" plus the attach pitch over a host that may be fully attached. The
    // .catch() eight lines down already says "Could not read Ubuntu Pro status." for a transport
    // that throws; this is the same answer arriving as a 200.
    if(d && (d.unreadable || d.unreachable || d.success === false)){
      // A changed host key or a read cut off part-way is flagged unreachable too, and `code` says
      // which: the route's own sentence (already in the viewer's language) names the way out,
      // "Re-trust host key", which the fixed "could not read" hid. As remote_manage.js does.
      var why = d.code;
      var said = (why && why !== 'host_unreachable' && d.message)
        ? d.message
        : t('Could not read Ubuntu Pro status on this host, so it is unknown.');
      EL.innerHTML = '<div class="d-flex align-items-center gap-2 mb-2">'
        + '<span class="badge bg-warning text-dark">Unknown</span></div>'
        + '<p class="small text-secondary mb-2">' + escapeHtml(said)
        + '</p>';  // nosemgrep - the one value goes through escapeHtml
      return;
    }
    if(!d || d.installed === false){
      // nosemgrep - static literal; attachForm() is fixed markup too.
      EL.innerHTML = '<div class="d-flex align-items-center gap-2 mb-2"><span class="badge bg-secondary">Not attached</span></div>'
        // Whole sentences: the bold words split them into fragments no catalog key matched.
        + '<p class="small text-secondary mb-2">' + escapeHtml(t('Ubuntu Pro is free for personal use (up to 5 machines) and adds ~10 years of security updates (ESM) plus kernel Livepatch.'))
        + ' ' + tfHtml('Get a token at {link}.', {link: UPRO_LINK})
        + ' ' + escapeHtml(t('The client will be installed automatically when you attach.')) + '</p>'
        + attachForm() + '<div id="upro-msg" class="small mt-2"></div>';
      return;
    }
    if(!d.attached){
      // nosemgrep - static literal; attachForm() is fixed markup too.
      EL.innerHTML = '<div class="d-flex align-items-center gap-2 mb-2"><span class="badge bg-secondary">Not attached</span></div>'
        + '<p class="small text-secondary mb-2">' + escapeHtml(t('Attach this host to your free Ubuntu Pro subscription for ~10 years of security updates (ESM) and kernel Livepatch.'))
        + ' ' + tfHtml('Get a token at {link}.', {link: UPRO_LINK}) + '</p>'
        + attachForm() + '<div id="upro-msg" class="small mt-2"></div>';
      return;
    }
    renderAttached(d);
  }
  // An attached host: contract, account and expiry, then one row per service with its toggle.
  function renderAttached(d){
    var head = '<div class="d-flex align-items-center gap-2 mb-2 flex-wrap"><span class="badge bg-success">Attached</span>'
      + (d.contract ? '<span class="small text-secondary">'+e(d.contract)+'</span>' : '')
      + (d.account ? '<span class="small text-secondary">· '+e(d.account)+'</span>' : '')
      + (d.expires ? '<span class="small text-secondary">· '+tfHtml('expires {date}', {date: d.expires.slice(0,10)})+'</span>' : '') + '</div>';
    var rows = '';
    (d.services||[]).forEach(function(s){
      var en = s.status === 'enabled';
      var badge = en ? '<span class="badge bg-success">enabled</span>'
        : (s.status === 'disabled' ? '<span class="badge bg-secondary">disabled</span>' : '<span class="badge bg-secondary">'+e(s.status||'—')+'</span>');
      var canToggle = (s.entitled === 'yes');
      var btn = !canToggle ? '<span class="small text-secondary">not entitled</span>'
        : (en ? '<button class="btn btn-outline-secondary btn-sm py-0"' + _da('_uproService', [s.name, 'disable']) + '>Disable</button>'
              : '<button class="btn btn-outline-success btn-sm py-0"' + _da('_uproService', [s.name, 'enable']) + '>Enable</button>');
      rows += '<tr><td class="small"><code>'+e(s.name)+'</code><div class="text-secondary fs-r68">'+e(s.description||'')+'</div></td><td>'+badge+'</td><td class="text-end">'+btn+'</td></tr>';
    });
    // nosemgrep - head/rows/btn are built above with e() on every value from the server.
    EL.innerHTML = head
      + '<div class="table-responsive"><table class="table table-sm mb-2 align-middle"><tbody>'+rows+'</tbody></table></div>'
      + '<button class="btn btn-outline-danger btn-sm"' + _da('_uproDetach') + '><i class="bi bi-x-circle"></i> Detach</button>'
      + '<div id="upro-msg" class="small mt-2"></div>';
  }
  function refresh(){
    if(!EL) return;
    EL.innerHTML = '<div class="text-secondary small"><i class="bi bi-arrow-repeat"></i> Checking Ubuntu Pro…</div>';
    fetch(MOUNT + '/api/remote/' + HOST + '/pro-status').then(function(r){ return r.json(); })
      .then(render).catch(function(){ EL.innerHTML = '<div class="text-danger small">Could not read Ubuntu Pro status.</div>'; });
  }
  // A change's answer. Read again only when it worked: the block is redrawn with the reason of a refusal in it.
  function answered(d){
    msg((d.success ? '✓ ' : '✗ ') + (d.message || ''), d.success ? 'success' : 'danger');
    if(d.success) setTimeout(refresh, 800);
  }
  // Quietly re-read without blanking the card — keeps the shown value until the new one lands.
  // "Until the new one lands" means a READING: a payload that says the host could not be read is
  // not one, and overwriting the persisted status with it trades a known value for an unknown.
  // load() passes `initial` precisely so the card never blanks; this used to undo that.
  function quietRefresh(){
    if(!EL) return;
    fetch(MOUNT + '/api/remote/' + HOST + '/pro-status').then(function(r){ return r.json(); })
      .then(function(d){
        var typed = document.getElementById('upro-token');
        if(typed && typed.value) return;      // a token is being typed into the block
        if(d && (d.unreadable || d.unreachable || d.success === false)) return;
        render(d);
      }).catch(function(){});
  }
  return {
    // `initial` (the persisted status) paints instantly so the card never blanks to a spinner;
    // it's then refreshed silently in the background. Without it, fall back to the spinner path.
    load: function(hostId, elId, initial){
      HOST = hostId; EL = document.getElementById(elId);
      if(initial){ render(initial); quietRefresh(); } else { refresh(); }
    },
    attach: function(){
      var t = document.getElementById('upro-token'); if(!t) return;
      var token = t.value.trim(); if(!token){ msg('Enter your Ubuntu Pro token first.', 'danger'); return; }
      _proStepUp(function(){
      msg('Attaching… this can take a minute.', 'info');
      fetch(MOUNT + '/api/remote/' + HOST + '/pro-attach', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({token: token})})
        .then(function(r){ return r.json(); }).then(answered)
        .catch(function(){ msg('✗ Request failed', 'danger'); });
      });
    },
    service: function(name, action){
      _proStepUp(function(){
      msg(tf(action==='enable' ? 'Enabling {name}… this can take a moment.' : 'Disabling {name}… this can take a moment.', {name: name}), 'info');
      fetch(MOUNT + '/api/remote/' + HOST + '/pro-service', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({service:name, action:action})})
        .then(function(r){ return r.json(); }).then(answered)
        .catch(function(){ msg('✗ Request failed', 'danger'); });
      });
    },
    detach: function(){
      confirmDialog({title:'Detach Ubuntu Pro', icon:'shield-slash', confirmClass:'btn-danger', confirmLabel:'Detach',
        bodyText:'Detach this host from Ubuntu Pro? Security (ESM) updates and Livepatch will stop.',
        onConfirm:function(){ _proStepUp(function(){
          msg('Detaching…', 'info');
          fetch(MOUNT + '/api/remote/' + HOST + '/pro-detach', {method:'POST'})
            .then(function(r){ return r.json(); }).then(answered)
            .catch(function(){ msg('✗ Request failed', 'danger'); });
        }); }});
    }
  };
})();

// A backup archive uploaded in pieces (routes/backup_upload): start with its size, send each piece as
// raw bytes at the offset the server holds (it answers where it is when a piece's answer was lost),
// then finish. `base` is the start URL; pieces go to base+'/'+id and the end to base+'/'+id+'/finish'.
// onProgress(sent, total). Resolves with the finish answer, or with the first refusal.
//
// Every request is the person's own upload, however long after the click it is sent: marked
// X-Panel-Background: 0, so the sign-in's idle clock moves with each piece (the wrapper above would
// mark a piece sent 10 s after the last click as a timer's, and an upload longer than the idle
// timeout was cut off by a 401 part way).
//
// A piece whose answer was lost (no answer at all, a proxy's error page, a host that could not be
// reached, or the server still busy with the same piece) is sent again at the same offset after a
// pause (RETRY_MS): a piece the host did append comes back 409 with where it is now, and
// the upload goes on from there, so a phone changing networks does not lose the whole upload. Only
// once the retries are spent is the upload cancelled (the server then lets the next one start at
// once), and a request that never answered rejects as before. A busy answer spends no retry: the
// first piece may still be writing for as long as the server gives a piece (300 s), so it is asked
// again every BUSY_PAUSE_MS until BUSY_MS has passed, and the upload goes on from where it got to.
window.backupUpload = function(file, base, onProgress){
  var RETRY_MS = [2000, 5000, 10000, 20000], BUSY_MS = 330000, BUSY_PAUSE_MS = 5000;
  var retryable = function(res){
    var d = res.d || {};
    return res.status >= 500 || d.busy === true || (res.status === 200 && d.success !== true && !d.resume);
  };
  var headers = function(type){ return {'Content-Type': type || 'application/json', 'X-Panel-Background': '0'}; };
  var post = function(url, body, type){
    return fetch(url, {method: 'POST', headers: headers(type), body: body})
      .then(function(r){ return r.json(); });
  };
  // A piece's answer with its HTTP status: a 5xx, a busy answer or a host error is worth sending again.
  var piece = function(url, body){
    return fetch(url, {method: 'POST', headers: headers('application/octet-stream'), body: body})
      .then(function(r){ return r.json().then(function(d){ return {status: r.status, d: d}; }); });
  };
  return post(base, JSON.stringify({size: file.size})).then(function(start){
    if(!start || !start.success || !start.id) return start || {success: false};
    var chunk = Number(start.chunk) || 4194304, at = 0, tries = 0, lost = 0, busyUntil = 0;
    // The same piece again after a pause; once the pauses are spent, cancelled (and a lost request rethrown).
    var again = function(err, d){
      if(d && d.busy === true){
        busyUntil = busyUntil || Date.now() + BUSY_MS;
        if(Date.now() < busyUntil) return new Promise(function(done){ setTimeout(done, BUSY_PAUSE_MS); }).then(next);
      }
      if(lost >= RETRY_MS.length){
        return err ? cancel(null).then(function(){ throw err; }) : cancel(d);
      }
      var wait = RETRY_MS[lost++];
      return new Promise(function(done){ setTimeout(done, wait); }).then(next);
    };
    var next = function(){
      if(onProgress) onProgress(at, file.size);
      if(at >= file.size) return finish(0);
      return piece(base + '/' + start.id + '?offset=' + at, file.slice(at, Math.min(at + chunk, file.size))).then(function(res){
        var d = res.d;
        if(d && d.success){ at = Number(d.received); tries = 0; lost = 0; busyUntil = 0; return next(); }
        if(d && d.resume && tries < 3){ at = Number(d.received) || 0; tries++; return next(); }
        return retryable(res) ? again(null, d) : cancel(d);
      }, function(err){ return again(err, null); });
    };
    // A finish whose answer did not come back is asked again (the server kept the upload for it).
    var finish = function(n){
      return post(base + '/' + start.id + '/finish', '{}').then(function(d){
        if(d && !d.success && d.retry && n < 3) return finish(n + 1);
        return (d && (d.success || !d.retry)) ? d : cancel(d);
      });
    };
    // Anything else that failed: the part file is removed and the upload released, then the refusal shown.
    var cancel = function(d){
      return post(base + '/' + start.id + '/cancel', '{}').then(function(){ return d || {success: false}; },
                                                                function(){ return d || {success: false}; });
    };
    return next();
  });
};

// Ubuntu Pro changes are root-level, so the server asks for the password again after the step-up
// window: confirm it in a dialog here first (step_up_form.js's window.stepUpThen) so the page stays put.
function _proStepUp(go){ if(window.stepUpThen) window.stepUpThen(go, window.STEP_UP_TOTP === true); else go(); }
