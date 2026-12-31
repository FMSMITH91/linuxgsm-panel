// Shared helpers of the Websites pages (templates/websites.html and website.html): window.WS.
// Every value from the server (a site's name, a domain, a file name, a log line) reaches the page
// through textContent or an attribute, never innerHTML (OWASP Cross Site Scripting Prevention Cheat
// Sheet, "Safe Sinks"), so a hostile name stays text. Element names are constants. Controls carry
// data-action/data-args for panel.js's dispatcher: no inline handler, which the page's nonce-only
// policy would refuse anyway. A link the server hands back (a site's address, an app's admin page) is
// used only when it is http(s), so no javascript: address can become a link.
(function () {
  'use strict';
  var WS = {};
  // The routes the pages call (panel/routes/websites*.py). One place, so a renamed route is one edit —
  // except a step-up route (the proxy's install, settings and options, a customer, a database's
  // credentials, password and delete, a site's online, delete, backup restore and certificate): its
  // address is written where it is sent, inside the WS.stepUp callback, so the step-up gate (unit
  // part261) sees that it is only sent after the password check.
  WS.R = {
    list: '/api/websites',
    site: function (id) { return '/api/websites/' + id; },
    act: function (id, verb) { return '/websites/' + id + '/' + verb; },
    add: '/websites/add',
    installApp: '/websites/install-app',
    page: function (id) { return '/websites/' + id; }
  };
  WS.T = function (s) { return window.t ? window.t(s) : s; };
  WS.TF = function (s, v) { return window.tf ? window.tf(s, v) : s; };
  WS.el = function (id) { return document.getElementById(id); };
  WS.url = function (path) { return (window.MOUNT || '') + path; };
  WS.node = function (tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    return e;
  };
  // A value someone typed or a host reported: text the translator must leave alone.
  WS.raw = function (tag, cls, text) {
    var e = WS.node(tag, cls, text);
    e.setAttribute('data-no-i18n', '');
    return e;
  };
  WS.icon = function (name) {
    var i = WS.node('i', 'bi bi-' + name);
    i.setAttribute('aria-hidden', 'true');
    return i;
  };
  WS.clear = function (e) { if (e) e.replaceChildren(); return e; };
  WS.show = function (id, on) { var e = typeof id === 'string' ? WS.el(id) : id; if (e) e.hidden = !on; };
  WS.button = function (text, icon, action, args, cls) {
    var b = WS.node('button', 'btn btn-sm ' + (cls || 'btn-outline-secondary'));
    b.type = 'button';
    if (icon) { b.appendChild(WS.icon(icon)); b.appendChild(document.createTextNode(' ')); }
    b.appendChild(WS.node('span', null, text));
    b.setAttribute('data-action', action);
    if (args && args.length) b.setAttribute('data-args', JSON.stringify(args));
    return b;
  };
  WS.say = function (id, text, kind) {
    var m = WS.el(id);
    if (!m) return;
    m.textContent = text || '';
    m.className = 'small mt-1 ' + (kind === 'ok' ? 'text-success' : kind === 'err' ? 'text-danger' : 'text-secondary');
  };
  WS.safeUrl = function (u) {
    return (typeof u === 'string' && /^https?:\/\/[^\s/]/i.test(u)) ? u : '';
  };
  // A same-origin panel path the server suggests (a fix for a missing precondition): /x, never //x.
  WS.safePath = function (p) {
    return (typeof p === 'string' && /^\/(?![/\\])[\w\-./?=&#]*$/.test(p)) ? p : '';
  };
  function answer(r) {
    return r.json().catch(function () { return {success: false, message: WS.T('The panel sent an answer it could not read.')}; });
  }
  function failed() { return {success: false, message: WS.T('The panel could not be reached. Check the connection and try again.')}; }
  WS.get = function (path) {
    return fetch(WS.url(path), {cache: 'no-store'}).then(answer, failed);
  };
  WS.post = function (path, body) {
    return fetch(WS.url(path), {method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(body || {})}).then(answer, failed);
  };
  WS.postForm = function (path, fd) {
    return fetch(WS.url(path), {method: 'POST', body: fd}).then(answer, failed);
  };
  // A high-risk action asks for the password again first when the sign-in is old (step_up_form.js).
  WS.stepUp = function (go) { if (window.stepUpThen) window.stepUpThen(go, window.STEP_UP_TOTP === true); else go(); };
  WS.toast = function (msg, kind) { if (window.toast) window.toast(msg, kind || 'info'); };
  // A size in bytes as people read it: 512 B, 3.4 KB, 12 MB, 1.2 GB (1024 per step); '' for no number.
  WS.size = function (n) {
    if (typeof n !== 'number' || !Number.isFinite(n) || n < 0) return '';
    var units = ['B', 'KB', 'MB', 'GB', 'TB'], i = 0;
    while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
    return (i === 0 || n >= 10 ? String(Math.round(n)) : n.toFixed(1)) + ' ' + units[i];
  };
  WS.done = function (d, msgId) {
    var ok = !!(d && d.success);
    var text = (d && d.message) || (ok ? WS.T('Saved.') : WS.T('That did not work. Nothing was changed.'));
    if (msgId) WS.say(msgId, text, ok ? 'ok' : 'err'); else WS.toast(text, ok ? 'success' : 'danger');
    return ok;
  };
  function isSuper() {
    var page = WS.el('ws-page');
    return (WS.siteFlags && WS.siteFlags.super === '1') || !!(page && page.dataset.super === '1');
  }
  var FIXES = {domains: {label: 'Open the Domains tab', path: function (id) { return WS.R.page(id) + '?tab=domains'; }},
    proxy: {label: 'Install the web proxy', path: function () { return '/websites#wp-card'; }}};
  // A TXT record to create, in a monospace box: its name and its value each on a line of its own with a Copy button,
  // never only inside a sentence (selecting a long value by hand can lose a character). Appended to `parent`.
  window.wsCopyText = function (text) { if (window.copyText) window.copyText(String(text || ''), WS.T('Copied.')); };
  WS.recordBox = function (parent, name, value) {
    var box = WS.node('div', 'ws-record mt-1');
    [[WS.T('Record name'), name], [WS.T('Value'), value]].forEach(function (f) {
      var row = WS.node('div', 'd-flex flex-wrap gap-1 align-items-center');
      row.appendChild(WS.node('span', 'text-secondary', f[0]));
      row.appendChild(WS.raw('code', 'text-break', String(f[1] || '')));
      row.appendChild(WS.button(WS.T('Copy'), 'clipboard', 'wsCopyText', [String(f[1] || '')]));
      box.appendChild(row);
    });
    parent.appendChild(box);
    return box;
  };
  // The records a refusal's problems still need (services/website_online), under its sentence.
  function recordRows(m, problems) {
    (problems || []).forEach(function (p) {
      if (p && p.kind === 'record') WS.recordBox(m, p.record, p.value);
    });
  }
  // A refusal to put a site online, said in `msgId`: its sentence, the records to copy, and a link to the one place
  // that fixes it (the Domains tab, or with no web proxy the proxy card on the list).
  WS.onlineRefused = function (d, msgId, id) {
    WS.done(d, msgId);
    var m = WS.el(msgId);
    if (!m || !d) return;
    recordRows(m, d.problems);
    var fix = WS.pick(FIXES, d.fix, null);
    if (fix && (d.fix !== 'proxy' || isSuper())) {
      var a = WS.node('a', 'ms-1', WS.T(fix.label));
      a.href = WS.url(fix.path(Number(id)));
      m.appendChild(a);
    }
  };
  // Whether site `id` could go online now (POST /websites/<id>/enable/check: its domains checked, nothing changed),
  // asked BEFORE the password: a refusal is said at once, nobody types a password for nothing. then(ok, answer).
  WS.onlineCheck = function (id, msgId, then) {
    WS.say(msgId, WS.T('Checking its domains…'));
    WS.post('/websites/' + Number(id) + '/enable/check', {}).then(function (c) {
      return {c: c, ok: !!(c && c.success)};
    }).then(function (r) {
      if (!r.ok) { WS.onlineRefused(r.c, msgId, id); then(false, r.c); return; }
      WS.say(msgId, '');
      then(true, r.c);
    }, function () {
      // An answer that could not be read is said, never left as an unhandled rejection.
      WS.say(msgId, WS.T('That did not work. Nothing was changed.'), 'err');
      then(false, null);
    });
  };
  // Put site `id` online (POST /websites/<id>/enable, administrators of the site; the server decides): the check
  // first, then the password when it is needed, then the change. Its answer is said in `msgId`; a refusal the Domains
  // tab fixes (fix: "domains") gets a link there. `then(ok)` runs after the answer.
  WS.putOnline = function (id, msgId, then) {
    WS.onlineCheck(id, msgId, function (ready, c) {
      if (!ready) { if (then) then(false, c); return; }
      WS.stepUp(function () {
        WS.say(msgId, WS.T('Putting it online…'));
        WS.post('/websites/' + Number(id) + '/enable', {}).then(function (d) {
          var ok = !!(d && d.success);
          if (ok) WS.done(d, msgId); else WS.onlineRefused(d, msgId, id);
          if (then) then(ok, d);
        }).catch(function () {
          // A failure in the answer's handling is said, never left as an unhandled rejection.
          WS.say(msgId, WS.T('That did not work. Nothing was changed.'), 'err');
          if (then) then(false, null);
        });
      });
    });
  };

  window.WS = WS;
})();

// The words for states and kinds, the install steps, and the php.ini line check.
(function () {
  'use strict';
  var WS = window.WS;
  WS.STATE = {creating: 'Setting up', running: 'Running', stopped: 'Stopped', failed: 'Failed',
    removing: 'Removing'};
  WS.KIND = {static: 'Plain site', php: 'PHP site', wordpress: 'WordPress', phpbb: 'phpBB forum',
    app: 'Node.js app'};
  WS.PHP_KINDS = {php: 1, wordpress: 1, phpbb: 1};
  // A domain's cert_state: the certificate the web proxy serves (websites_domains.cert_kind), by its issuer.
  WS.CERT = {issued: "Certificate active (Let's Encrypt)", zerossl: 'Certificate active (ZeroSSL)', other: 'Certificate active',
    staging: 'Test certificate (browsers do not trust it)', local: 'Local certificate (browsers do not trust it)',
    pending: 'Certificate pending', failed: 'Certificate failed', own: 'Your own certificate',
    tunnel: 'HTTPS by the tunnel (Cloudflare)'};
  WS.TRUSTED = ['issued', 'zerossl', 'other', 'own', 'tunnel'];
  // A map's own entry for a value the server sent, else the fallback ("constructor" is no state).
  WS.pick = function (map, key, fallback) {
    return Object.prototype.hasOwnProperty.call(map, key) ? map[key] : fallback;
  };
  WS.stateLabel = function (s) { return WS.T(WS.pick(WS.STATE, s, 'State unknown')); };
  WS.kindLabel = function (k) { return WS.T(WS.pick(WS.KIND, k, 'Website')); };
  WS.dot = function (state) {
    var cls = state === 'running' ? 'status-online' : (state === 'failed' || state === 'stopped') ? 'status-offline' : 'status-unknown';
    var d = WS.node('span', 'status-dot ' + cls);
    d.setAttribute('aria-hidden', 'true');
    return d;
  };

  // The steps of an app install or a site being set up: one row each, with its state.
  var STEP_ICON = {done: 'check-circle-fill text-success', running: 'arrow-repeat ws-spin', failed: 'x-circle-fill text-danger',
    undone: 'arrow-counterclockwise text-secondary', left: 'exclamation-triangle-fill text-warning', pending: 'circle text-secondary'};
  // left: a step whose undo failed after the install failed (it is still in place; deleting the site tries again).
  // pending: not started yet (it was "Waiting", read as a step stuck on something); one that does wait says on what.
  var STEP_WORD = {done: 'Done', running: 'Running', failed: 'Failed', undone: 'Undone', left: 'Not undone', pending: 'Not started yet'};
  // The recipe engine's step types (and the setup of a plain site), in plain words; a step the page
  // does not know shows the label the server sent.
  var STEP_LABEL = {account: 'Create the site account', database: 'Create the database',
    download: 'Download and check the app', config: 'Write the app settings', container: 'Start the site container',
    installer: 'Run the app installer', 'web-installer': 'Run the app installer', permissions: 'Set file permissions',
    harden: 'Remove the app installer', https: 'Turn on HTTPS',
    image: 'Build or download the site image (a few minutes on a small host)'};
  // How long a step has run: "45 s", "3 min 05 s" ('' for no number).
  WS.elapsed = function (n) {
    if (typeof n !== 'number' || !Number.isFinite(n) || n < 0) return '';
    var m = Math.floor(n / 60), sec = Math.floor(n % 60);
    return m ? WS.TF('{m} min {s} s', {m: String(m), s: (sec < 10 ? '0' : '') + sec}) : WS.TF('{s} s', {s: String(sec)});
  };
  // The running step's time since its last progress, what it waits on, and (no progress for a while) what to check
  // (services/website_progress).
  function stepProgress(li, s) {
    var took = WS.elapsed(s.elapsed);
    if (took) li.appendChild(WS.node('span', 'small text-secondary ws-step-time', took));
    if (s.detail) li.appendChild(WS.raw('div', 'small text-secondary ws-step-detail', String(s.detail)));
    if (s.stalled && s.hint) li.appendChild(WS.raw('div', 'small text-warning ws-step-stalled', String(s.hint)));
  }
  WS.renderSteps = function (box, install) {
    WS.clear(box);
    var steps = (install && install.steps) || [];
    var ol = WS.node('ol', 'list-unstyled mb-0 ws-steps');
    steps.forEach(function (s) {
      var st = WS.pick(STEP_ICON, s.state, null) ? s.state : 'pending';
      var li = WS.node('li', 'ws-step ws-step-' + st);
      li.appendChild(WS.icon(STEP_ICON[st]));
      var known = Object.prototype.hasOwnProperty.call(STEP_LABEL, s.key) ? STEP_LABEL[s.key] : '';
      li.appendChild(known ? WS.node('span', 'ws-step-label', WS.T(known)) : WS.raw('span', 'ws-step-label', s.label || s.key || ''));
      li.appendChild(WS.node('span', 'small text-secondary ws-step-state', WS.T(STEP_WORD[st])));
      if (st === 'running') stepProgress(li, s);
      ol.appendChild(li);
    });
    box.appendChild(ol);
    return ol;
  };

  // The Advanced php.ini box, line by line, as the panel will judge it (the server checks again and
  // has the last word). Returns [{line, problem}] — empty when every line is acceptable.
  var INI_MAX = 8192;
  var INI_REFUSED = {extension: 1, zend_extension: 1, auto_prepend_file: 1, auto_append_file: 1, include_path: 1,
    open_basedir: 1, 'extension_dir': 1, expose_php: 1, allow_url_include: 1, 'sys_temp_dir': 1, 'upload_tmp_dir': 1,
    'openssl.cafile': 1, 'curl.cainfo': 1};
  function iniLine(raw) {
    var line = raw.trim();
    if (!line || line.charAt(0) === ';') return '';
    if (line.charAt(0) === '[') return 'Sections are not used here: write key = value lines only.';
    var eq = line.indexOf('=');
    if (eq < 1) return 'Each line is key = value.';
    var key = line.slice(0, eq).trim().toLowerCase();
    if (!/^[a-z][a-z0-9_.]{0,63}$/.test(key)) return 'A setting name is letters, digits, dots and underscores.';
    if (WS.pick(INI_REFUSED, key, 0)) return 'This setting is managed by the panel and cannot be set here.';
    var val = line.slice(eq + 1).trim();
    if (/[\x00-\x1f]/.test(val) || val.length > 512) return 'The value is too long or has control characters.';
    return '';
  }
  WS.iniProblems = function (text) {
    var out = [];
    text = String(text == null ? '' : text);
    if (text.length > INI_MAX) return [{line: 0, problem: 'The box holds at most 8192 characters.'}];
    text.split('\n').forEach(function (raw, i) {
      var p = iniLine(raw);
      if (p) out.push({line: i + 1, problem: p});
    });
    return out;
  };
})();

// ── answers about one of several things, and what putting a site online does ──
(function () {
  'use strict';
  var WS = window.WS;
  // For an answer to a request about one thing on a page that can switch to another (`read`: which one is on
  // screen, `name`: this one's). still(): it is on screen yet. done(): WS.done while it is, else said beside the
  // page with its name.
  WS.asked = function (read, name) {
    var still = window.stillOn(read);
    return {still: still, done: function (d, msgId) {
      if (still()) return WS.done(d, msgId);
      var ok = !!(d && d.success);
      WS.toast(name + ': ' + ((d && d.message) || WS.T(ok ? 'Saved.' : 'That did not work. Nothing was changed.')), ok ? 'success' : 'danger');
      return ok;
    }};
  };
  // What putting a site online does, by how visitors reach its host (WebsiteProxy.exposure_mode).
  var ONLINE_NOTE = {
    public: 'Putting it online opens ports 80 and 443 to the internet and gets a certificate for its domains. Each domain must point at this host first.',
    restricted: 'Putting it online opens ports 80 and 443 to the networks this host lists, not to everyone, and gets a certificate for its domains.',
    tunnel: "Putting it online opens no port: visitors come in through this host's tunnel, which serves HTTPS for its domains."
  };
  WS.onlineNote = function (mode) { return WS.T(WS.pick(ONLINE_NOTE, mode, ONLINE_NOTE.public)); };
})();

// A form drawn again while it is being filled in: a control the viewer changed and has not saved keeps what they set.
// `own`: {name: {get, set}} for a value that is no single control. fill(id, v) draws one; keep(ids) is what they hold
// as a save is sent, and saved(kept), once it worked, has those still holding it follow the panel again.
window.WS.edits = function (own) {
  'use strict';
  var WS = window.WS, shown = {};      // what each control held when it was last filled
  function held(id) {
    if (own[id]) return own[id].get();
    var e = WS.el(id);
    if (!e) return null;
    return e.type === 'checkbox' ? e.checked : e.value;
  }
  function put(id, v) {
    if (own[id]) { own[id].set(v); return; }
    var e = WS.el(id);
    if (!e || v == null) return;
    if (e.type === 'checkbox') e.checked = !!v; else e.value = String(v);
  }
  return {
    fill: function (id, v) {
      var was = held(id), edited = id in shown && was !== shown[id];
      put(id, v);
      shown[id] = held(id);
      if (edited) put(id, was);
    },
    keep: function (ids) { var kept = {}; ids.forEach(function (id) { kept[id] = held(id); }); return kept; },
    saved: function (kept) { Object.keys(kept).forEach(function (id) { if (held(id) === kept[id]) shown[id] = kept[id]; }); },
    forget: function (which) { Object.keys(shown).filter(function (id) { return which(id); }).forEach(function (id) { delete shown[id]; }); }
  };
};
// Every button on the page that runs `action`, off while one of them is at work.
window.WS.pressable = function (action, on) {
  document.querySelectorAll('[data-action="' + action + '"]').forEach(function (b) { b.disabled = !on; });
};
