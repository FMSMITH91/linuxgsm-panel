// A website's PHP, Performance, Rules and App panels (templates/_website_php.html, _website_performance.html,
// _website_rules.html, _website_app.html), fed by website_site.js (WS.onSite) from GET /api/websites/<id>:
//   php:  {versions: [{version, eol}], version, settings: {memory_limit, ..., display_errors, allow_url_fopen}, custom}
//   perf: {opcache, opcache_memory_mb, opcache_revalidate_s, object_cache, object_cache_host,
//          object_cache_port, page_cache, page_cache_ttl, static_cache}
//   rules: [{type: redirect, from, to, code} | {type: header, name, value} | {type: deny, path}], raw_rules
//   app:  {versions: [..], version, build, start, port, env_names: [..]}
// and saved to POST /websites/<id>/{php, performance, cache/purge, rules, app}; GET php/effective reads
// what PHP really uses. The server validates every value again and has the last word; the checks here
// only say early what it will say. OWASP's PHP values (PHP Configuration Cheat Sheet, "php.ini") are
// printed beside the fields; a value outside one shows a note and is saved anyway.
(function () {
  'use strict';
  var WS = window.WS;
  if (!WS || !WS.siteId) return;
  var ID = WS.siteId, st = {envNames: [], rules: []};

  // A control only an administrator of the site may change: shown to everyone who runs it, read-only with the
  // reason for the others (the server refuses their change anyway).
  function adminOnly(el, whoId) {
    if (!el) return;
    el.disabled = !WS.can.admin;
    WS.show(whoId, !WS.can.admin);
  }
  // ── PHP ──
  function bytes(v) {
    var m = /^(-1|\d+)([KMG]?)$/i.exec(String(v || '').trim());
    if (!m) return null;
    if (m[1] === '-1') return Infinity;
    return Number(m[1]) * ({'': 1, K: 1024, M: 1048576, G: 1024 * 1024 * 1024})[m[2].toUpperCase()];   // bytes per unit
  }
  WS.phpNotes = function () {
    var notes = [];
    document.querySelectorAll('[data-owasp]').forEach(function (inp) {
      var rec = inp.getAttribute('data-owasp'), v = inp.value;
      if (v === '') return;
      var over = inp.type === 'number' ? Number(v) > Number(rec) : bytes(v) > bytes(rec);
      if (over) notes.push(WS.TF("{key} is above OWASP's {value}. It is still saved.", {key: inp.getAttribute('data-php'), value: rec}));
    });
    var de = WS.el('wphp-display_errors');
    if (de && de.checked) notes.push(WS.T('display_errors is on: visitors can see error details. OWASP recommends Off. It is still saved.'));
    var uf = WS.el('wphp-allow_url_fopen');
    if (uf && uf.checked) {
      notes.push(WS.T("allow_url_fopen is on: PHP code can open web addresses as files. OWASP recommends Off. MyBB's File Verification needs it on. It is still saved."));
    } else if (uf && st.app === 'mybb') {
      // Off on a MyBB site: its File Verification can only say "a problem communicating with the MyBB server".
      notes.push(WS.T("MyBB's File Verification needs allow_url_fopen on. Off is OWASP's value: turn it on only if you use File Verification."));
    }
    return notes;
  };
  window.wsPhpCheck = function () {
    var box = WS.clear(WS.el('wphp-notes'));
    if (!box) return;
    WS.phpNotes().forEach(function (n) { box.appendChild(WS.node('div', null, n)); });
  };
  // The folded Advanced box says how many settings it holds, so none sits unseen behind an unlabelled toggle.
  function iniCount(text) {
    return String(text || '').split('\n').filter(function (ln) { ln = ln.trim(); return ln && ln.charAt(0) !== ';'; }).length;
  }
  window.wsIniCheck = function () {
    var box = WS.clear(WS.el('wphp-ini-problems'));
    var count = iniCount(WS.el('wphp-ini').value);
    var sum = WS.el('wphp-adv-sum');
    if (sum) sum.textContent = WS.TF('Advanced php.ini: {n} settings', {n: count});
    var probs = WS.iniProblems(WS.el('wphp-ini').value);
    probs.slice(0, 10).forEach(function (p) {
      box.appendChild(WS.node('li', null, p.line ? WS.TF('Line {n}: {problem}', {n: p.line, problem: WS.T(p.problem)}) : WS.T(p.problem)));
    });
    return probs.length === 0;
  };
  function renderPhp(php) {
    var sel = WS.el('wphp-version');
    if (!sel || !php) return;
    WS.clear(sel);
    (php.versions || []).forEach(function (v) {
      var o = WS.node('option', null, v.eol ? WS.TF('{version} (end of support)', {version: String(v.version)}) : String(v.version));
      o.value = String(v.version);
      sel.appendChild(o);
    });
    sel.value = php.version || '';
    adminOnly(sel, 'wphp-version-who');
    var eol = WS.el('wphp-eol');
    WS.show(eol, !!php.eol_note);
    if (php.eol_note) eol.textContent = php.eol_note;
    var s = php.settings || {};
    document.querySelectorAll('[data-php]').forEach(function (inp) {
      var v = s[inp.getAttribute('data-php')];
      // A switch is saved as On or Off: the text "Off" is not on.
      if (inp.type === 'checkbox') inp.checked = v === true || v === 'On'; else inp.value = v == null ? '' : String(v);
    });
    WS.el('wphp-ini').value = php.custom || '';
    window.wsPhpCheck();
    window.wsIniCheck();
  }
  window.wsPhpSave = function (e) {
    if (e && e.preventDefault) e.preventDefault();
    if (!window.wsIniCheck()) { WS.say('wphp-msg', WS.T('Fix the Advanced php.ini lines first.'), 'err'); return; }
    var settings = {};
    document.querySelectorAll('[data-php]').forEach(function (inp) {
      settings[inp.getAttribute('data-php')] = inp.type === 'checkbox' ? inp.checked : inp.value.trim();
    });
    WS.say('wphp-msg', WS.T('Saving…'));
    WS.post(WS.R.act(ID, 'php'), {version: WS.el('wphp-version').value, settings: settings, custom: WS.el('wphp-ini').value})
      .then(function (d) { WS.done(d, 'wphp-msg'); });
  };
  window.wsPhpEffective = function () {
    WS.get(WS.R.act(ID, 'php/effective')).then(function (d) {
      var body = WS.clear(WS.el('wphp-eff-rows'));
      var vals = (d && d.values) || {};
      var keys = Object.keys(vals).sort(function (a, b) { return a.localeCompare(b); });
      if (!keys.length) {
        var tr0 = WS.node('tr');
        tr0.appendChild(WS.node('td', 'text-secondary', (d && d.message) || WS.T('PHP did not answer. Is the site running?')));
        body.appendChild(tr0);
      }
      keys.forEach(function (k) {
        var tr = WS.node('tr');
        tr.appendChild(WS.raw('td', 'font-monospace', k));
        tr.appendChild(WS.raw('td', 'font-monospace text-break', String(vals[k])));
        body.appendChild(tr);
      });
    });
  };

  // ── Performance ──
  function setPerf(p) {
    if (!p || !WS.el('wperf-page')) return;
    var map = {'wperf-opcache': p.opcache, 'wperf-obj': p.object_cache, 'wperf-page': p.page_cache, 'wperf-static': p.static_cache};
    // A setting that does not apply (greyed: a site without PHP) reads off, never on behind the grey.
    Object.keys(map).forEach(function (id) { var e = WS.el(id); if (e) e.checked = !!map[id] && !!live(id); });
    var nums = {'wperf-op-mem': p.opcache_memory_mb, 'wperf-op-reval': p.opcache_revalidate_s, 'wperf-ttl': p.page_cache_ttl};
    Object.keys(nums).forEach(function (id) { var e = WS.el(id); if (e && nums[id] != null) e.value = String(nums[id]); });
    adminOnly(WS.el('wperf-obj'), 'wperf-obj-who');
    st.perf = p;
    window.wsPageCacheCheck();
    var info = WS.el('wperf-obj-info');
    if (info) {
      WS.clear(info);
      WS.show(info, !!(p.object_cache && p.object_cache_host));
      if (p.object_cache && p.object_cache_host) {
        // WordPress reads the address and password itself (its wp-config, from the panel's read-only file); other
        // code reads the file, or is given them here, once, after the password check.
        info.appendChild(WS.node('div', null, p.object_cache_wordpress
          ? WS.T('WordPress sites the panel installs have its address and password set already: install the Redis Object Cache plugin in WordPress and press Enable Object Cache.')
          : WS.T("Your code reads the password from this file, or press Show connection settings:")));
        if (!p.object_cache_wordpress && p.object_cache_file) info.appendChild(WS.raw('code', 'd-block user-select-all', p.object_cache_file));
        info.appendChild(WS.raw('code', 'd-block user-select-all', p.object_cache_host + ':' + p.object_cache_port));
        info.appendChild(WS.button(WS.T('Show connection settings'), 'key', 'wsCacheReveal', [], 'btn-outline-secondary mt-1'));
        var conn = WS.node('div', 'small font-monospace ws-db-conn mt-1', '');
        conn.id = 'wperf-obj-conn';
        info.appendChild(conn);
      }
    }
  }
  window.wsCacheReveal = function () {
    WS.stepUp(function () {
      WS.post('/websites/' + ID + '/object-cache/credentials', {}).then(function (d) {
        var box = WS.el('wperf-obj-conn');
        if (!box || !d || !d.success) { WS.done(d, 'wperf-msg'); return; }
        WS.clear(box);
        // The password masked until Show is pressed, with Copy (secret_field.js): never in the page's text before.
        [['Host', d.host], ['Port', d.port], ['Password', null]].forEach(function (kv) {
          var line = WS.node('div', 'd-flex flex-wrap gap-1 align-items-center');
          line.appendChild(WS.node('span', 'text-secondary', WS.T(kv[0]) + ': '));
          line.appendChild(kv[1] === null ? window.secretField({value: String(d.password == null ? '' : d.password)})
            : WS.raw('span', 'user-select-all', kv[1] == null ? '' : String(kv[1])));
          box.appendChild(line);
        });
      });
    });
  };
  // A field in a disabled fieldset (the PHP caches of a site without PHP) is shown greyed and never sent.
  function live(id) { var e = WS.el(id); return e && !(e.closest && e.closest('fieldset[disabled]')) ? e : null; }
  function checked(id) { var e = live(id); return e ? e.checked : undefined; }
  function num(id) { var e = live(id); return e && e.value !== '' ? Number(e.value) : undefined; }
  window.wsPerfSave = function (e) {
    if (e && e.preventDefault) e.preventDefault();
    var body = {opcache: checked('wperf-opcache'), opcache_memory_mb: num('wperf-op-mem'), opcache_revalidate_s: num('wperf-op-reval'),
      object_cache: checked('wperf-obj'), page_cache: checked('wperf-page'), page_cache_ttl: num('wperf-ttl'), static_cache: checked('wperf-static')};
    WS.say('wperf-msg', WS.T('Saving…'));
    WS.post(WS.R.act(ID, 'performance'), body).then(function (d) {
      if (WS.done(d, 'wperf-msg')) { st.perfDone = false; WS.reload(); }
    });
  };
  // Keep pages for and Purge cache only do something while the page cache is on (saved) and the host's web proxy
  // has it: otherwise they stay in view, disabled, with the reason and where to change it.
  function pageCacheWhy(p, on) {
    if (!on) return WS.T('Turn the page cache on first.');
    return p.page_cache_ready ? '' : (p.page_cache_why || '');
  }
  function setDisabled(id, off) { var e = WS.el(id); if (e) e.disabled = off; }
  window.wsPageCacheCheck = function () {
    var p = st.perf || {}, box = WS.el('wperf-page');
    var on = !!(box && box.checked);
    var why = pageCacheWhy(p, on);
    setDisabled('wperf-ttl', !!why);
    // Purge empties what the saved setting stores: never while the switch is only flipped and not yet saved.
    setDisabled('wperf-purge', !!why || !p.page_cache);
    var text = why || (p.page_cache ? '' : WS.T('Save first: the page cache starts with the next visits.'));
    var line = WS.el('wperf-page-why');
    if (line) { line.textContent = text; WS.show(line, !!text); }
  };
  window.wsPurge = function () {
    WS.say('wperf-msg', WS.T('Purging…'));
    WS.post(WS.R.act(ID, 'cache/purge'), {}).then(function (d) { WS.done(d, 'wperf-msg'); });
  };

  // ── Rules ──
  var RULE = {
    redirect: {title: 'Redirect', fields: [['from', 'From path', '/old-page'], ['to', 'To address or path', '/new-page']]},
    header: {title: 'Response header', fields: [['name', 'Header name', 'X-Frame-Options'], ['value', 'Value', 'SAMEORIGIN']]},
    deny: {title: 'Blocked path', fields: [['path', 'Path', '/private']]}};
  function ruleField(i, key, label, example, value) {
    var wrap = WS.node('div', 'flex-grow-1 minw-0');
    var id = 'wr-' + i + '-' + key;
    var lab = WS.node('label', 'form-label small mb-0', WS.T(label));
    lab.htmlFor = id;
    var inp = WS.node('input', 'form-control form-control-sm font-monospace');
    inp.id = id;
    inp.type = 'text';
    inp.maxLength = 512;
    inp.placeholder = example;
    inp.setAttribute('data-no-i18n', '');
    inp.setAttribute('data-rule', String(i));
    inp.setAttribute('data-key', key);
    inp.value = value == null ? '' : String(value);
    wrap.appendChild(lab);
    wrap.appendChild(inp);
    return wrap;
  }
  function codeSelect(i, value) {
    var sel = WS.node('select', 'form-select form-select-sm fx-9');
    sel.setAttribute('aria-label', WS.T('Redirect code'));
    sel.setAttribute('data-rule', String(i));
    sel.setAttribute('data-key', 'code');
    sel.setAttribute('data-no-i18n', '');
    ['301', '302', '307', '308'].forEach(function (c) { var o = WS.node('option', null, c); o.value = c; sel.appendChild(o); });
    sel.value = String(value || 301);
    return sel;
  }
  function ruleRow(r, i) {
    var spec = WS.pick(RULE, r.type, null);
    if (!spec) return null;
    var row = WS.node('div', 'ws-rule');
    row.appendChild(WS.node('div', 'small fw-semibold', WS.T(spec.title)));
    var fields = WS.node('div', 'd-flex flex-wrap gap-2 align-items-end');
    spec.fields.forEach(function (fd) { fields.appendChild(ruleField(i, fd[0], fd[1], fd[2], r[fd[0]])); });
    if (r.type === 'redirect') fields.appendChild(codeSelect(i, r.code));
    var rm = WS.button('', 'x-lg', 'wsRuleRemove', [i], 'btn-outline-danger');
    rm.setAttribute('aria-label', WS.T('Remove this rule'));
    fields.appendChild(rm);
    row.appendChild(fields);
    return row;
  }
  function readRules() {
    document.querySelectorAll('[data-rule]').forEach(function (inp) {
      var r = st.rules[Number(inp.getAttribute('data-rule'))];
      if (r) r[inp.getAttribute('data-key')] = inp.getAttribute('data-key') === 'code' ? Number(inp.value) : inp.value.trim();
    });
    return st.rules;
  }
  WS.renderRules = function () {
    var box = WS.clear(WS.el('wr-list'));
    if (!box) return;
    st.rules.forEach(function (r, i) { var row = ruleRow(r, i); if (row) box.appendChild(row); });
    WS.show('wr-empty', !st.rules.length);
  };
  window.wsRuleAdd = function (type) {
    readRules();
    st.rules.push({type: type});
    WS.renderRules();
  };
  window.wsRuleRemove = function (i) {
    readRules();
    st.rules.splice(i, 1);
    WS.renderRules();
  };
  window.wsRulesSave = function (e) {
    if (e && e.preventDefault) e.preventDefault();
    var body = {rules: readRules()};
    var raw = WS.el('wr-raw');
    if (raw) body.raw = raw.value;
    WS.say('wr-msg', WS.T('Checking and saving…'));
    WS.post(WS.R.act(ID, 'rules'), body).then(function (d) { WS.done(d, 'wr-msg'); });
  };

  // ── App (Node.js) ──
  // A row whose value the panel holds: its name is fixed, and an empty value box means "keep it".
  function envSaved(row) {
    var n = row.querySelector('[data-env="name"]');
    n.readOnly = true;
    n.setAttribute('data-saved', '1');
    row.querySelector('[data-env="value"]').placeholder = WS.T('Saved: leave empty to keep');
  }
  function envRow(name, saved) {
    var row = WS.node('div', 'd-flex flex-wrap gap-2 mb-1 ws-env');
    var n = WS.node('input', 'form-control form-control-sm font-monospace fx-12');
    n.type = 'text';
    n.maxLength = 64;
    n.value = name || '';
    n.setAttribute('aria-label', WS.T('Variable name'));
    n.setAttribute('data-env', 'name');
    n.setAttribute('autocomplete', 'off');
    var v = WS.node('input', 'form-control form-control-sm font-monospace fx-14');
    v.type = 'password';
    v.setAttribute('aria-label', WS.T('Value'));
    v.setAttribute('data-env', 'value');
    v.setAttribute('autocomplete', 'off');
    var rm = WS.button('', 'x-lg', 'wsEnvRemove', ['@self'], 'btn-outline-danger');
    rm.setAttribute('aria-label', WS.T('Remove this variable'));
    row.appendChild(n);
    row.appendChild(v);
    row.appendChild(rm);
    if (saved) envSaved(row);
    return row;
  }
  function renderApp(app) {
    var sel = WS.el('wapp-version');
    if (!sel || !app) return;
    WS.clear(sel);
    (app.versions || []).forEach(function (v) { var o = WS.node('option', null, String(v)); o.value = String(v); sel.appendChild(o); });
    sel.value = app.version || '';
    WS.el('wapp-port').value = app.port == null ? '' : String(app.port);
    WS.el('wapp-build').value = app.build || '';
    WS.el('wapp-start').value = app.start || '';
    // What a new app starts with (the catalog's commands), shown where the field is emptied.
    WS.el('wapp-build').placeholder = app.build_default;
    WS.el('wapp-start').placeholder = app.start_default;
    ['wapp-version', 'wapp-port', 'wapp-build', 'wapp-start'].forEach(function (id) { adminOnly(WS.el(id), 'wapp-who'); });
    st.envNames = (app.env_names || []).slice();
    var box = WS.clear(WS.el('wapp-env'));
    st.envNames.forEach(function (n) { box.appendChild(envRow(n, true)); });
  }
  window.wsEnvAdd = function () { WS.el('wapp-env').appendChild(envRow('', false)); };
  window.wsEnvRemove = function (btn) { var row = btn && btn.closest ? btn.closest('.ws-env') : null; if (row) row.remove(); };
  function envRows() { var box = WS.el('wapp-env'); return Array.prototype.slice.call(box ? box.children : []); }
  // What was sent is saved now: its rows keep their value from here on, and a box still holding what was sent is
  // emptied. A row changed or added while the save ran is left as typed, for the next save.
  function envWasSaved(env) {
    st.envNames = Object.keys(env);
    envRows().forEach(function (row) {
      var name = row.querySelector('[data-env="name"]').value.trim(), v = row.querySelector('[data-env="value"]');
      if (st.envNames.indexOf(name) < 0) return;
      if (v.value === env[name]) v.value = '';
      envSaved(row);
    });
  }
  WS.envBody = function () {
    var env = {}, seen = {};
    envRows().forEach(function (row) {
      var name = row.querySelector('[data-env="name"]').value.trim();
      var value = row.querySelector('[data-env="value"]').value;
      if (!name) return;
      seen[name] = 1;
      env[name] = value === '' && row.querySelector('[data-saved]') ? null : value;
    });
    var removed = st.envNames.filter(function (n) { return !seen[n]; });
    return {env: env, env_remove: removed};
  };
  window.wsAppSave = function (e) {
    if (e && e.preventDefault) e.preventDefault();
    var envs = WS.envBody();
    var body = {runtime_version: WS.el('wapp-version').value, app_port: num('wapp-port'), build_command: WS.el('wapp-build').value.trim(),
      start_command: WS.el('wapp-start').value.trim(), env: envs.env, env_remove: envs.env_remove};
    WS.say('wapp-msg', WS.T('Saving and rebuilding…'));
    WS.post(WS.R.act(ID, 'app'), body).then(function (d) {
      if (!WS.done(d, 'wapp-msg')) return;     // refused: what was typed stays, for the next try
      envWasSaved(envs.env);
      WS.reload();
    });
  };

  // Build and start: the app's install and build command over its current files, then a restart (its settings as saved).
  window.wsAppBuild = function () {
    WS.say('wapp-msg', WS.T('Building…'));
    WS.post(WS.R.act(ID, 'app/build'), {}).then(function (d) { if (WS.done(d, 'wapp-msg')) WS.reload(); });
  };

  // Each panel is filled once, from the first answer: a status poll while the site starts must not
  // overwrite what is being typed.
  function renderRulesOnce(d) {
    st.rules = (d.rules || []).map(function (r) { return Object.assign({}, r); });
    WS.renderRules();
    var raw = WS.el('wr-raw');
    if (raw && d.raw_rules != null) raw.value = d.raw_rules;
  }
  // [flag, the answer's key, what fills the panel]: each runs once its part of the answer is there.
  var FILL = [['phpDone', 'php', renderPhp], ['perfDone', 'perf', setPerf], ['appDone', 'app', renderApp]];
  WS.onSite(function (d) {
    st.app = (d.site && d.site.app) || '';
    FILL.forEach(function (f) {
      if (!st[f[0]] && d[f[1]]) { f[2](d[f[1]]); st[f[0]] = true; }
    });
    if (WS.el('wr-list') && !st.rulesDone) { renderRulesOnce(d); st.rulesDone = true; }
  });
})();
