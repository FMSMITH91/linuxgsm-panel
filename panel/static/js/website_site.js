// One website's page (templates/website.html and its _website_*.html panels). Reads
// GET /api/websites/<id> (one probe, cached briefly by the server):
//   {success, site: {id, name, kind, state, state_reason, enabled, open_url, image: {name, version,
//      update_available}, software, app (the recipe), app_version, php_version, runtime_version, last_backup, usage: {mem_mb, disk_mb,
//      cpu_pct}, limits: {mem_mb, cpu_milli, pids, disk_mb, max_body_mb, backup_keep}, access_log,
//      full_egress, customer_note}, install: {state, steps, error, site_url, admin_url},
//    logs: [last lines when failed], domains: [{id, domain, path, address, shared_note, is_primary, dns_state,
//      cert_state, cert_not_after, cert_error}], folder_domains: [..], dns: {a: [..], aaaa: [..]},
//    databases: [{id, name, user}], ...}
// The PHP, Performance, Rules and App panels (website_tuning.js) and Files (website_files.js) are fed
// from here through WS.onSite. Actions POST to /websites/<id>/<verb>; the page decides nothing the
// server does not check again (websites_access.site_for on every route).
(function () {
  'use strict';
  var WS = window.WS;
  var ROOT = WS.el('ws-site');
  if (!ROOT) return;
  var F = ROOT.dataset;
  var ID = Number(F.siteId);
  var st = {d: null, tab: 'overview', poll: null, hooks: []};
  WS.siteId = ID;
  WS.siteFlags = F;
  WS.can = {manage: F.manage === '1', files: F.files === '1', admin: F.admin === '1', sup: F.super === '1'};
  WS.onSite = function (fn) { st.hooks.push(fn); if (st.d) fn(st.d); };
  WS.siteAct = function (verb, body, msgId) {
    return WS.post(WS.R.act(ID, verb), body).then(function (d) { var ok = WS.done(d, msgId); if (ok) WS.reload(); return d; });
  };

  // ── header: state, the main button (never hidden from someone who may use it), Open site ──
  var MAIN = {running: {label: 'Stop', icon: 'stop-fill', cls: 'btn-outline-danger', verb: 'stop'},
    stopped: {label: 'Start', icon: 'play-fill', cls: 'btn-success', verb: 'start'},
    failed: {label: 'Retry', icon: 'arrow-repeat', cls: 'btn-warning', verb: 'start'},
    creating: {label: 'Setting up…', icon: 'hourglass-split', cls: 'btn-secondary', verb: ''},
    removing: {label: 'Removing…', icon: 'hourglass-split', cls: 'btn-secondary', verb: ''}};
  var UNFINISHED = {label: 'Delete and add again', icon: 'trash', cls: 'btn-outline-danger', verb: 'delete'};
  // A new Node.js app waits for its files: Start could only fail; building installs its packages and starts it.
  var WAITING = {label: 'Build and start', icon: 'hammer', cls: 'btn-success', verb: 'app/build'};
  var UNFINISHED_ASK = {label: 'Ask an administrator to delete it', icon: 'info-circle', cls: 'btn-secondary', verb: ''};
  function waiting(s) { return s.state === 'stopped' && s.kind === 'app' && !!s.state_reason; }
  // The main button: by state; an app whose install stopped part-way cannot be set up again, so it is deleted and
  // added again (administrators); a new app waiting for its files is built and started.
  function mainFor(s) {
    if (s.state === 'failed' && s.setup_unfinished) return WS.can.admin ? UNFINISHED : UNFINISHED_ASK;
    return waiting(s) ? WAITING : WS.pick(MAIN, s.state, MAIN.creating);
  }
  function renderHead(s) {
    var dot = WS.el('ws-dot');
    if (dot) dot.className = WS.dot(s.state).className;
    WS.el('ws-state').textContent = WS.stateLabel(s.state);
    WS.el('ws-online').textContent = WS.T(s.enabled ? 'Online' : 'Offline');
    var open = WS.el('ws-open'), url = WS.safeUrl(s.open_url);
    if (open) { WS.show(open, !!url); if (url) open.href = url; }
    WS.show('ws-offline', !s.enabled && s.state !== 'creating' && s.state !== 'removing');
    WS.el('ws-offline-note').textContent = WS.onlineNote(st.d.exposure);
    var b = WS.el('ws-main');
    if (!b) return;
    var m = mainFor(s);
    b.className = 'btn btn-sm ' + m.cls;
    b.disabled = !m.verb;
    b.dataset.verb = m.verb;
    WS.el('ws-main-icon').className = 'bi bi-' + m.icon;
    WS.el('ws-main-label').textContent = WS.T(m.label);
  }
  window.wsMain = function () {
    var b = WS.el('ws-main');
    var verb = b ? b.dataset.verb : 'start';
    if (!verb) return;
    if (verb === 'delete') { window.wsDelete(); return; }
    if (verb === 'stop') {
      window.confirmDialog({title: WS.T('Stop this website?'), icon: 'stop-circle', confirmClass: 'btn-danger',
        confirmLabel: WS.T('Stop'), bodyText: WS.T('Visitors see an error until it is started again.'),
        onConfirm: function () { WS.siteAct('stop', {}, 'ws-msg'); }});
      return;
    }
    WS.say('ws-msg', WS.T(verb === 'app/build' ? 'Building…' : 'Starting…'));
    WS.siteAct(verb, {}, 'ws-msg');
  };
  window.wsPutOnline = function () { WS.putOnline(ID, 'ws-offline-msg', function (ok) { if (ok) WS.reload(); }); };
  window.wsRestart = function () { WS.say('ws-msg', WS.T('Restarting…')); WS.siteAct('restart', {}, 'ws-msg'); };
  // A PHP site's Update builds its image on the host (minutes): answered while it still runs, it is followed here,
  // saying for how long, until it ends (routes/websites_update).
  window.wsUpdateImage = function () {
    WS.stepUp(function () {
      WS.say('ws-msg', WS.T('Updating…'));
      WS.post(WS.R.act(ID, 'update-image'), {}).then(function (d) {
        if (d.success && d.status) followUpdate(d.status, d.message); else if (WS.done(d, 'ws-msg')) WS.reload();
      });
    });
  };
  function followUpdate(url, said) {
    WS.say('ws-msg', said);
    var misses = 0;
    var tick = function () {
      WS.get(url).then(function (s) {
        if (s.state === 'done' || s.state === 'failed') { WS.say('ws-msg', s.message, s.state === 'done' ? 'ok' : 'err'); WS.reload(); return; }
        if (s.state === 'running') {
          misses = 0;
          var n = Math.max(0, Math.trunc(Number(s.seconds) || 0));
          WS.say('ws-msg', WS.T('Updating…') + ' (' + Math.floor(n / 60) + ':' + ('0' + (n % 60)).slice(-2) + ')');
        } else if (s.success && !s.state) { WS.say('ws-msg', WS.T(NO_ANSWER), 'err'); return; }
        misses += 1;
        if (misses > 30) { WS.say('ws-msg', WS.T(NO_ANSWER), 'err'); return; }
        setTimeout(tick, s.success ? 4000 : 8000);
      });
    };
    setTimeout(tick, 3000);
  }
  var NO_ANSWER = 'The panel did not answer. The update may still be running: the History shows how it ends.';

  // A failed site leads with why, its last log lines and Retry: never an empty page.
  function renderFailed(d) {
    var failed = d.site.state === 'failed';
    WS.show('ws-failed', failed);
    if (!failed) return;
    WS.el('ws-failed-reason').textContent = d.site.state_reason || WS.T('No reason was recorded.');
    // Retry installs the site again; an app whose install stopped part-way is deleted instead (the main button).
    WS.show('ws-failed-retry', !d.site.setup_unfinished);
    WS.el('ws-failed-log').textContent = (d.logs || []).slice(-20).join('\n') || WS.T('No log lines yet.');
  }
  // Why a stopped app is not running (it waits for its files): said under the header, with the way to them.
  function renderWaiting(s) {
    var on = waiting(s);
    WS.show('ws-waiting', on);
    if (on) WS.el('ws-waiting-reason').textContent = s.state_reason;
  }
  // Its disk limit: what the panel's last reading means (services/website_disk.note), under every tab.
  function renderDisk(note) {
    var box = WS.el('ws-disk-note');
    if (!box) return;
    WS.show(box, !!note);
    if (!note) return;
    box.className = 'alert py-2 px-2 small alert-' + (note.level === 'danger' ? 'danger' : 'warning');
    box.textContent = note.text;
  }
  function renderInstall(d) {
    var inst = d.install || {};
    var on = inst.state === 'running' || (d.site.state === 'creating' && (inst.steps || []).length > 0);
    WS.show('ws-install', on);
    if (on) WS.renderSteps(WS.el('ws-install-steps'), inst);
    return on;
  }

  // ── tabs: one panel at a time, picked by ?tab= ──
  window.wsTab = function (name) {
    var known = false;
    document.querySelectorAll('[data-ws-tab]').forEach(function (b) {
      var on = b.getAttribute('data-ws-tab') === name;
      known = known || on;
      b.classList.toggle('active', on);
      b.setAttribute('aria-selected', on ? 'true' : 'false');
    });
    if (!known) return window.wsTab('overview');
    st.tab = name;
    document.querySelectorAll('[data-ws-pane]').forEach(function (p) { p.hidden = p.getAttribute('data-ws-pane') !== name; });
    try { history.replaceState(null, '', '?tab=' + encodeURIComponent(name)); } catch (e) { /* the address bar is a nicety */ }
    if (name === 'files' && window.wsFilesOpen) window.wsFilesOpen();
    if (name === 'backups' && WS.loadBackups) WS.loadBackups();
    if (name === 'rules' && WS.loadBlocked) WS.loadBlocked();
    return false;
  };

  // ── overview ──
  function setText(id, text) { var e = WS.el(id); if (e) e.textContent = text == null || text === '' ? '—' : String(text); }
  // A figure that could not be read says so, with why: never an empty bar that looks like a measurement.
  function unread(why) { return WS.T("Couldn't read") + (why ? ': ' + why : ''); }
  function meter(id, used, max, text, why) {
    var m = WS.el(id);
    if (!m) return;
    m.hidden = used == null;
    if (used == null) { setText(id + '-text', unread(why)); return; }
    m.max = max > 0 ? max : 1;
    // Amber from 80 % of the limit and red from 95 %, as the disk warning works.
    m.low = m.max * 0.8;
    m.high = m.max * 0.95;
    m.optimum = 0;
    m.value = Math.max(0, Math.min(used || 0, m.max));
    setText(id + '-text', text);
  }
  function renderOverview(s) {
    setText('ws-ov-kind', WS.kindLabel(s.kind));
    var img = s.image || {}, u = s.usage || {}, why = u.unread || {};
    // What runs, in a person's words (the server's software line); the image it runs from only as the tooltip.
    setText('ws-ov-software', s.software);
    var sw = WS.el('ws-ov-software');
    if (sw) sw.title = img.name ? [img.name, img.version].filter(Boolean).join(' ') : '';
    setText('ws-ov-backup', backupText(s.last_backup));
    // An app whose own health page warns about the settings file the panel keeps read-only says why, once.
    setText('ws-ov-config-note', s.config_note || '');
    WS.show('ws-ov-config-note', !!s.config_note);
    renderUpdate(img);
    renderUsage(u, s.limits || {}, why);
  }
  // An update waiting: how many and what, and when it installs by itself (or the note that it waits).
  function renderUpdate(img) {
    WS.show('ws-update', !!img.update_available);
    WS.show('ws-update-box', !!img.update_available);
    setText('ws-update-ready', img.ready || '');
    setText('ws-update-when', img.when || '');
    var cost = WS.el('ws-update-cost');
    if (cost) cost.textContent = img.cost || '';
    setText('ws-update-off', img.note || '');
    WS.show('ws-update-off', !!img.note);
    WS.show('ws-update-when', !img.note);     // the note already says it waits for Update now
  }
  // Limits are an administrator's; anyone else sees the figure alone.
  function mbText(used, max) { return max ? used + ' / ' + max + ' MB' : used + ' MB'; }
  function renderUsage(u, l, why) {
    meter('ws-mem', u.mem_mb, l.mem_mb || u.mem_mb, mbText(u.mem_mb, l.mem_mb), why.mem_mb);
    meter('ws-disk', u.disk_mb, l.disk_mb || u.disk_mb, mbText(u.disk_mb, l.disk_mb), why.disk_mb);
    meter('ws-cpu', u.cpu_pct, 100, u.cpu_pct + ' %', why.cpu_pct);
    var note = WS.el('ws-cpu-note');
    if (note) { note.textContent = u.cpu_note || ''; WS.show(note, !!u.cpu_note); }
  }
  // The newest backup's time; "" when the host said there is none; null when it could not be read (a dash).
  function backupText(when) { return when || (when === '' ? WS.T('None yet') : ''); }
  window.wsLoadLogs = function () {
    WS.get(WS.R.act(ID, 'logs')).then(function (d) {
      var none = d && d.success ? WS.T('No log lines yet.') : (d && d.message) || WS.T('The log could not be read.');
      WS.el('ws-logs').textContent = (d && d.lines && d.lines.length) ? d.lines.join('\n') : none;
    });
  };

  // ── load ──
  function render(d) {
    st.d = d;
    var s = d.site || {};
    renderHead(s);
    renderWaiting(s);
    renderDisk(s.disk_note);
    renderFailed(d);
    var installing = renderInstall(d);
    renderOverview(s);
    st.hooks.forEach(function (fn) { fn(d); });
    clearTimeout(st.poll);
    if (installing || s.state === 'creating' || s.state === 'removing') st.poll = setTimeout(WS.reload, 3000);
  }
  WS.reload = function () {
    return WS.get(WS.R.site(ID)).then(function (d) {
      if (!d || d.success === false || !d.site) { WS.done(d, 'ws-msg'); return; }
      render(d);
    });
  };
})();

// Domains and databases.
(function () {
  'use strict';
  var WS = window.WS;
  if (!WS || !WS.siteId) return;
  var ID = WS.siteId;
  var st = {d: null};
  // ── domains ──
  var DNS = {unchecked: 'DNS not checked yet', matching: 'DNS points here',
    mismatch: 'DNS points elsewhere', private: 'DNS points to a private address', failed: 'DNS check failed'};
  var SERVED = ['matching', 'cdn'];
  // A domain behind a CDN names it (the server's cdn_name, from the signed catalog's presets).
  function dnsLabel(dm) {
    if (dm.dns_state === 'cdn') return WS.TF('DNS goes through {provider}', {provider: String(dm.cdn_name || '')});
    return WS.T(WS.pick(DNS, dm.dns_state, DNS.unchecked));
  }
  function domainRow(dm) {
    var li = WS.node('li', 'ws-row');
    var top = WS.node('div', 'd-flex flex-wrap gap-2 align-items-baseline');
    top.appendChild(WS.raw('strong', 'text-break', dm.address || dm.domain));
    if (dm.is_primary) top.appendChild(WS.node('span', 'ws-chip', WS.T('Primary')));
    li.appendChild(top);
    li.appendChild(domainInfo(dm));
    // A site in a folder shares its domain's origin with the other sites on it (services/website_folders).
    if (dm.shared_note) li.appendChild(WS.raw('div', 'small text-warning text-break', dm.shared_note));
    // Ownership (services/website_ownership): the TXT record to create before it is served, or how it was shown.
    if (dm.owner_note) li.appendChild(WS.raw('div', 'small text-break ' + (dm.owner_proof ? 'text-secondary' : 'text-warning'), dm.owner_note));
    // The record still needed, each part with a Copy button (WS.recordBox): never only inside the sentence above.
    if (dm.owner_record) WS.recordBox(li, dm.owner_record.name, dm.owner_record.value);
    domainNotes(li, dm);
    // What Cloudflare has for it, and its Create buttons (js/website_dns.js; a superadmin with Cloudflare connected).
    if (WS.dnsRow) WS.dnsRow(li, dm);
    if (WS.can.manage) li.appendChild(domainButtons(dm));
    return li;
  }
  // An operator's certificate (the site's, or one of the domain's own), unless a tunnel serves its own.
  function ownCert(dm) {
    return (dm.cert_mode === 'own' || dm.cert_mode === 'site') && !!dm.own_cert && dm.cert_state !== 'tunnel';
  }
  function certLabel(dm, own) {
    if (!own) return WS.T(WS.pick(WS.CERT, dm.cert_state, 'No certificate yet'));
    return WS.T(dm.cert_mode === 'site' ? "Uses the site's certificate" : 'Your own certificate');
  }
  // DNS state · certificate (yours: its issuer) · expiry.
  function domainInfo(dm) {
    var info = WS.node('div', 'small text-secondary');
    info.appendChild(WS.node('span', SERVED.indexOf(dm.dns_state) >= 0 ? 'text-success' : '', dnsLabel(dm)));
    info.appendChild(document.createTextNode(' · '));
    var trusted = !dm.cert_warning && WS.TRUSTED.indexOf(dm.cert_state) >= 0;
    var own = ownCert(dm);
    info.appendChild(WS.node('span', trusted ? 'text-success' : '', certLabel(dm, own)));
    if (own) {
      info.appendChild(document.createTextNode(' · '));
      info.appendChild(WS.node('span', null, WS.T('issuer')));
      info.appendChild(WS.raw('span', 'ms-1 text-break', String(dm.own_cert.issuer || '')));
      info.appendChild(document.createTextNode(' ·'));
    }
    if (dm.cert_not_after) {
      info.appendChild(WS.node('span', 'ms-1', WS.T('expires')));
      info.appendChild(WS.raw('span', 'ms-1 text-nowrap', String(dm.cert_not_after).slice(0, 10)));
    }
    return info;
  }
  function domainNotes(li, dm) {
    if (dm.cert_warning) li.appendChild(WS.raw('div', 'small text-warning text-break', dm.cert_warning));
    if (dm.cert_warning && WS.can.sup) li.appendChild(proxyLink());
    if (dm.cert_error) li.appendChild(WS.raw('div', 'small text-danger text-break', dm.cert_error));
    if (dm.cert_uncovered && dm.cert_state !== 'tunnel') li.appendChild(WS.raw('div', 'small text-secondary text-break', dm.cert_uncovered));
    if (dm.cdn_note) {
      // Folded: the steps matter once, and the row stays short on a phone.
      var det = WS.node('details', 'small text-secondary');
      det.appendChild(WS.node('summary', null, WS.TF('Behind {provider}: getting its certificate', {provider: String(dm.cdn_name || '')})));
      det.appendChild(WS.raw('div', 'text-break', dm.cdn_note));
      li.appendChild(det);
    }
  }
  // Where a host-wide setting is changed (a superadmin's Websites page), from the line that names it.
  function proxyLink() {
    var a = WS.node('a', 'small d-inline-block', WS.T("Open the web proxy's security settings"));
    a.href = WS.url('/websites#wp-opts-box');
    return a;
  }
  function domainButtons(dm) {
    var row = WS.node('div', 'd-flex flex-wrap gap-2 mt-1');
    row.appendChild(WS.button(WS.T('Check again'), 'arrow-repeat', 'wsDomain', ['check', Number(dm.id)]));
    if (!dm.is_primary) row.appendChild(WS.button(WS.T('Make primary'), 'star', 'wsDomain', ['primary', Number(dm.id)]));
    if (WS.can.sup && !dm.owner_proof) row.appendChild(WS.button(WS.T('Serve without the record'), 'shield-exclamation', 'wsDomainOverride', [Number(dm.id)]));
    row.appendChild(WS.button(WS.T('Remove'), 'x-lg', 'wsDomain', ['remove', Number(dm.id)], 'btn-outline-danger'));
    return row;
  }
  function renderDomains(d) {
    var list = WS.clear(WS.el('wd-list'));
    var doms = d.domains || [];
    if (!doms.length) list.appendChild(WS.node('li', 'small text-secondary', WS.T('No domain yet. A site is reached by its domain once one points here.')));
    doms.forEach(function (dm) { list.appendChild(domainRow(dm)); });
    renderFolderForm(d.folder_domains || []);
    renderSiteCert(d.site_cert);
    renderRecords(doms, d.dns || {}, d.tunnel);
  }
  // The record's name as most DNS providers ask for it inside the domain's zone: @ for the zone itself, else the
  // labels before it ("www"). The zone is guessed as the last two labels (three under a two-letter country code
  // with a common second level such as co.uk), so the full name stays beside it.
  var SLD = ['co', 'com', 'org', 'net', 'ac', 'gov', 'edu'];
  function shortName(domain) {
    var labels = String(domain).split('.');
    var n = labels.length > 2 && labels[labels.length - 1].length === 2 && SLD.indexOf(labels[labels.length - 2]) >= 0 ? 3 : 2;
    return labels.length <= n ? '@' : labels.slice(0, labels.length - n).join('.');
  }
  WS.shortName = shortName;
  function nameCell(domain) {
    var td = WS.node('td', 'text-break');
    td.appendChild(WS.raw('span', 'font-monospace fw-semibold', shortName(domain)));
    td.appendChild(WS.raw('span', 'd-block small text-secondary font-monospace', domain));
    return td;
  }
  // On a host in tunnel mode no record points here: the domain is routed to the tunnel in the provider's
  // dashboard, to the service address the server sends. The A/AAAA table is for the other modes.
  function renderRecords(doms, dns, tunnel) {
    WS.show('wd-tunnel', !!tunnel);
    var svc = WS.el('wd-tunnel-service');
    if (svc) svc.textContent = tunnel ? String(tunnel.service || '') : '';
    var body = WS.clear(WS.el('wd-records'));
    if (tunnel) { WS.show('wd-dns', false); return; }
    var want = doms.filter(function (x) { return SERVED.indexOf(x.dns_state) < 0; });
    var rows = [], seen = {};
    // A folder's record is its domain's: each domain once.
    want.forEach(function (x) {
      if (seen[x.domain]) return;
      seen[x.domain] = true;
      (dns.a || []).forEach(function (ip) { rows.push(['A', x.domain, ip]); });
      (dns.aaaa || []).forEach(function (ip) { rows.push(['AAAA', x.domain, ip]); });
    });
    WS.show('wd-dns', rows.length > 0);
    rows.forEach(function (r) {
      var tr = WS.node('tr');
      tr.appendChild(WS.raw('td', 'text-break font-monospace', r[0]));
      tr.appendChild(nameCell(r[1]));
      tr.appendChild(WS.raw('td', 'text-break font-monospace', r[2]));
      body.appendChild(tr);
    });
  }
  // The folder form: the domains the viewer's sites hold on this host, or greyed with the reason when there are none
  // (never hidden: it is an action the page offers).
  function renderFolderForm(doms) {
    var sel = WS.el('wd-folder-domain');
    if (!sel) return;
    var keep = sel.value;
    WS.clear(sel);
    doms.forEach(function (name) {
      var o = document.createElement('option');
      o.value = String(name);
      o.textContent = String(name);
      sel.appendChild(o);
    });
    if (keep && doms.indexOf(keep) >= 0) sel.value = keep;
    var none = !doms.length;
    ['wd-folder-domain', 'wd-folder-path', 'wd-folder-add'].forEach(function (id) { var e = WS.el(id); if (e) e.disabled = none; });
    WS.show('wd-folder-none', none);
  }
  // Add an address. One whose domain another tenant's website uses is added only once the viewer confirms the
  // server's sentence, which names both tenants and the shared sign-ins.
  function addAddress(body, onAdded) {
    WS.say('wd-msg', WS.T('Adding…'));
    WS.post(WS.R.act(ID, 'domains/add'), body).then(function (d) {
      if (d && d.confirm_shared && !body.confirm_shared) {
        WS.say('wd-msg', '');
        window.confirmDialog({title: WS.T('Share this domain with another tenant?'), icon: 'exclamation-triangle',
          confirmClass: 'btn-warning', confirmLabel: WS.T('Add it anyway'), bodyText: String(d.message || ''),
          onConfirm: function () { addAddress(Object.assign({}, body, {confirm_shared: true}), onAdded); }});
        return;
      }
      if (WS.done(d, 'wd-msg')) onAdded(d);
    });
  }
  window.wsFolderAdd = function (e) {
    if (e && e.preventDefault) e.preventDefault();
    var inp = WS.el('wd-folder-path'), sel = WS.el('wd-folder-domain');
    addAddress({domain: sel.value, folder: inp.value.trim()}, function (d) {
      inp.value = '';
      if (d.moved_note) WS.say('wd-msg', d.moved_note, 'err');
      WS.reload();
    });
  };
  window.wsDomainAdd = function (e) {
    if (e && e.preventDefault) e.preventDefault();
    var inp = WS.el('wd-domain');
    addAddress({domain: inp.value.trim()}, function () { inp.value = ''; WS.reload(); });
  };
  // The site's certificate line: its issuer, the domains on it and its expiry, or automatic.
  function renderSiteCert(sc) {
    var box = WS.clear(WS.el('wd-site-cert-text'));
    if (!box) return;
    if (!sc) { box.appendChild(WS.node('span', null, WS.T("Automatic (Let's Encrypt) for every domain"))); return; }
    box.appendChild(WS.raw('span', null, String(sc.issuer || '')));
    box.appendChild(document.createTextNode(' · '));
    box.appendChild(WS.node('span', null, WS.T('used for')));
    box.appendChild(WS.raw('span', 'ms-1', (sc.domains || []).join(', ') || '-'));
    box.appendChild(document.createTextNode(' · '));
    box.appendChild(WS.node('span', null, WS.T('expires')));
    box.appendChild(WS.raw('span', 'ms-1 text-nowrap', String(sc.not_after || '')));
    // Said once here for every domain on it (a domain's own line no longer repeats it).
    if (sc.warning) box.appendChild(WS.raw('span', 'd-block small text-warning text-break', String(sc.warning)));
  }
  // ── the site's certificate: automatic, or the operator's own (chain and key pasted once for the site) ──
  window.wsCertOpen = function () {
    var form = WS.el('wd-cert');
    if (!form) return;
    WS.el(st.d && st.d.site_cert ? 'wd-cert-own' : 'wd-cert-acme').checked = true;
    WS.el('wd-cert-pem').value = '';
    WS.el('wd-cert-key').value = '';
    WS.say('wd-cert-msg', '');
    WS.clear(WS.el('wd-cert-notes'));
    window.wsCertMode();
    WS.show(form, true);
    form.scrollIntoView({block: 'nearest'});
  };
  window.wsCertMode = function () { WS.show('wd-cert-own-fields', WS.el('wd-cert-own').checked); };
  window.wsCertCancel = function () { WS.el('wd-cert-key').value = ''; WS.show('wd-cert', false); };
  window.wsCertSave = function (e) {
    if (e && e.preventDefault) e.preventDefault();
    var own = WS.el('wd-cert-own').checked;
    var body = {mode: own ? 'own' : 'acme'};
    var key = WS.el('wd-cert-key');
    if (own) { body.cert = WS.el('wd-cert-pem').value; body.key = key.value; }
    key.value = '';                         // the key never stays in the page after it is sent
    // A stale sign-in confirms the password in place first (the route asks for it: step_up_required).
    WS.stepUp(function () {
      WS.say('wd-cert-msg', WS.T('Saving…'));
      WS.post('/websites/' + ID + '/cert', body).then(function (d) {
        var ok = WS.done(d, 'wd-cert-msg');
        var notes = WS.clear(WS.el('wd-cert-notes'));
        ((d && d.notes) || []).forEach(function (n) { notes.appendChild(WS.raw('li', 'text-warning-emphasis', n)); });
        if (ok) { WS.el('wd-cert-pem').value = ''; WS.reload(); }
      });
    });
  };
  window.wsDomain = function (verb, domainId) {
    // Removing: the records the panel made in Cloudflare for it can go too (a box ticked by default, js/website_dns.js).
    var dm = ((st.d && st.d.domains) || []).filter(function (x) { return Number(x.id) === Number(domainId); })[0];
    var box = verb === 'remove' && dm && WS.dnsRemoveBox ? WS.dnsRemoveBox([dm.domain]) : null;
    var go = function () {
      WS.say('wd-msg', WS.T('Working…'));
      var body = {id: domainId};
      if (box && box.on()) body.dns_delete = true;
      WS.post(WS.R.act(ID, 'domains/' + verb), body).then(function (d) { if (WS.done(d, 'wd-msg')) WS.reload(); });
    };
    if (verb !== 'remove') { go(); return; }
    window.confirmDialog({title: WS.T('Remove this domain?'), icon: 'x-circle', confirmClass: 'btn-danger', confirmLabel: WS.T('Remove'),
      bodyText: WS.T('The site stops answering on it and its certificate is no longer renewed.'), bodyNode: box ? box.node : null, onConfirm: go});
  };

  // A superadmin serves a domain without its ownership record: the reason is asked, kept and shown beside it.
  window.wsDomainOverride = function (domainId) {
    var box = WS.node('div', 'mt-2');
    var inp = document.createElement('input');
    inp.type = 'text';
    inp.className = 'form-control';
    inp.maxLength = 200;
    inp.id = 'wd-override-reason';
    var label = WS.node('label', 'form-label small', WS.T('Why (kept, and shown beside the domain)'));
    label.htmlFor = inp.id;
    box.appendChild(label);
    box.appendChild(inp);
    window.confirmDialog({title: WS.T('Serve this domain without its ownership record?'), icon: 'shield-exclamation',
      confirmClass: 'btn-warning', confirmLabel: WS.T('Serve it'), bodyNode: box,
      bodyText: WS.T('Nothing then shows this site owns the name. Do it only for a domain you know is this site owner\'s.'),
      onConfirm: function () {
        var reason = inp.value.trim();
        WS.stepUp(function () {
          WS.say('wd-msg', WS.T('Working…'));
          WS.post('/websites/' + ID + '/domains/override', {id: domainId, reason: reason}).then(function (d) {
            if (WS.done(d, 'wd-msg')) WS.reload();
          });
        });
      }});
  };

  // ── database ──
  function renderDatabases(d) {
    var list = WS.el('wdb-list');
    if (!list) return;
    WS.clear(list);
    var dbs = d.databases || [];
    if (!dbs.length) list.appendChild(WS.node('li', 'small text-secondary', WS.T('No database yet.')));
    dbs.forEach(function (db) {
      var li = WS.node('li', 'ws-row d-flex flex-wrap gap-2 align-items-center justify-content-between');
      li.appendChild(WS.raw('span', 'fw-semibold text-break', db.name));
      var acts = WS.node('span', 'd-flex flex-wrap gap-2');
      acts.appendChild(WS.button(WS.T('Show connection settings'), 'key', 'wsDbReveal', [Number(db.id)]));
      acts.appendChild(WS.button(WS.T('Reset password'), 'arrow-repeat', 'wsDbReset', [Number(db.id), String(db.app_settings || '')], 'btn-outline-warning'));
      if (WS.can.admin) acts.appendChild(WS.button(WS.T('Delete'), 'trash', 'wsDbDelete', [Number(db.id), String(db.name)], 'btn-outline-danger'));
      li.appendChild(acts);
      li.appendChild(WS.node('div', 'w-100 small font-monospace ws-db-conn', ''));
      li.lastChild.id = 'wdb-conn-' + Number(db.id);
      list.appendChild(li);
    });
  }
  window.wsDbAdd = function (e) {
    if (e && e.preventDefault) e.preventDefault();
    var inp = WS.el('wdb-name');
    WS.say('wdb-msg', WS.T('Creating…'));
    WS.post(WS.R.act(ID, 'databases/add'), {name: inp.value.trim()}).then(function (d) {
      if (WS.done(d, 'wdb-msg')) { inp.value = ''; WS.reload(); return; }
      var need = d && d.missing && d.missing[0];
      if (need && need.key === 'database' && WS.can.sup) {
        WS.el('wdb-msg').appendChild(WS.button(WS.T('Set up databases'), 'database-add', 'wsDbSetupHost', [Number(need.host_id) || 0], 'btn-warning ms-2'));
      }
    });
  };
  // A host with no database server (a superadmin): MariaDB set up in the background by the Databases code.
  window.wsDbSetupHost = function (hostId) {
    WS.stepUp(function () {
      WS.say('wdb-msg', WS.T('Setting up databases…'));
      WS.post('/api/remote/' + Number(hostId) + '/databases/setup', {}).then(function (d) { WS.done(d, 'wdb-msg'); });
    });
  };
  // A new password for the database's own user. `app` (the server's words): what happens to the site's app, which
  // gets the new password in the same step; "" for a database no app is known to use, whose code must then be given
  // it, shown masked under the row.
  window.wsDbReset = function (dbId, app) {
    window.confirmDialog({title: WS.T('Reset this database password?'), icon: 'key', confirmClass: 'btn-warning',
      confirmLabel: WS.T('Reset password'),
      bodyText: app || WS.T('The site stops reaching the database until its settings have the new password.'),
      onConfirm: function () {
        WS.stepUp(function () {
          WS.post('/websites/' + ID + '/databases/' + Number(dbId) + '/reset-password', {}).then(function (d) {
            if (WS.done(d, 'wdb-msg') && d.password) showConn(dbId, [['New password', null]], String(d.password));
          });
        });
      }});
  };
  // The connection settings under a database's row: `rows` as [label, value]; the password (`secret`) masked until
  // Show is pressed, with Copy (secret_field.js), never in the page's text before.
  function showConn(dbId, rows, secret) {
    var box = WS.el('wdb-conn-' + Number(dbId));
    if (!box) return;
    WS.clear(box);
    rows.forEach(function (kv) {
      var line = WS.node('div', 'd-flex flex-wrap gap-1 align-items-center');
      line.appendChild(WS.node('span', 'text-secondary', WS.T(kv[0]) + ': '));
      line.appendChild(kv[1] === null ? window.secretField({value: secret}) : WS.raw('span', 'user-select-all', String(kv[1])));
      box.appendChild(line);
    });
  }
  // Administrators only, with the database's name typed.
  window.wsDbDelete = function (dbId, name) {
    window.confirmDialog({title: WS.T('Delete this database?'), icon: 'trash', confirmClass: 'btn-danger', confirmLabel: WS.T('Delete'),
      bodyText: WS.T('Its tables and data are removed for good. Type the database name to confirm.'), requireText: name,
      requireLabel: WS.T('Database name'), onConfirm: function () {
        WS.stepUp(function () {
          WS.post('/websites/' + ID + '/databases/' + Number(dbId) + '/delete', {confirm: name}).then(function (d) {
            if (WS.done(d, 'wdb-msg')) WS.reload();
          });
        });
      }});
  };
  window.wsDbReveal = function (dbId) {
    WS.stepUp(function () {
      WS.post('/websites/' + ID + '/databases/credentials', {id: dbId}).then(function (d) {
        if (!WS.el('wdb-conn-' + dbId) || !d || !d.success) { WS.done(d, 'wdb-msg'); return; }
        var val = function (v) { return v == null ? '' : v; };
        showConn(dbId, [['Host', val(d.host)], ['Port', val(d.port)], ['Database', val(d.name)], ['User', val(d.user)],
                        ['Password', null]], String(val(d.password)));
      });
    });
  };
  WS.onSite(function (d) { st.d = d; renderDomains(d); renderDatabases(d); });
})();

// Backups and the administrators' Settings panel.
(function () {
  'use strict';
  var WS = window.WS;
  if (!WS || !WS.siteId) return;
  var ID = WS.siteId;
  var F = WS.siteFlags;
  // ── backups ──
  function backupRow(b) {
    var li = WS.node('li', 'ws-row');
    var top = WS.node('div', 'd-flex flex-wrap gap-2 align-items-baseline justify-content-between');
    top.appendChild(WS.raw('span', 'text-break fw-semibold', b.name));
    top.appendChild(WS.raw('span', 'small text-secondary', [b.when, WS.size(b.size)].filter(Boolean).join(' · ')));
    li.appendChild(top);
    var row = WS.node('div', 'd-flex flex-wrap gap-2 mt-1');
    if (WS.can.files) {
      var a = WS.node('a', 'btn btn-sm btn-outline-secondary');
      a.appendChild(WS.icon('download'));
      a.appendChild(WS.node('span', null, ' ' + WS.T('Download')));
      a.href = WS.url(WS.R.act(ID, 'backups/download') + '?name=' + encodeURIComponent(b.name));
      row.appendChild(a);
      row.appendChild(WS.button(WS.T('Restore'), 'arrow-counterclockwise', 'wsBackup', ['restore', String(b.name)], 'btn-outline-warning'));
    }
    if (WS.can.manage) row.appendChild(WS.button(WS.T('Delete'), 'trash', 'wsBackup', ['delete', String(b.name)], 'btn-outline-danger'));
    li.appendChild(row);
    return li;
  }
  function loadBackups() {
    var list = WS.el('wb-list');
    if (!list) return;
    WS.get(WS.R.act(ID, 'backups/list')).then(function (d) {
      WS.clear(list);
      var rows = (d && d.backups) || [];
      if (d && d.keep) WS.el('wb-keep').textContent = WS.TF('The newest {n} are kept.', {n: d.keep});
      if (!rows.length) list.appendChild(WS.node('li', 'small text-secondary', (d && d.success === false && d.message) || WS.T('No backups yet.')));
      rows.forEach(function (b) { list.appendChild(backupRow(b)); });
    });
  }
  window.wsBackupNow = function () {
    WS.say('wb-msg', WS.T('Backing up…'));
    WS.post(WS.R.act(ID, 'backups/create'), {}).then(function (d) { if (WS.done(d, 'wb-msg')) loadBackups(); });
  };
  var BACKUP_ASK = {
    restore: {title: 'Restore this backup?', body: 'The site stops, a safety backup is taken, then its files and databases are put back as they were.', label: 'Restore', cls: 'btn-warning'},
    'delete': {title: 'Delete this backup?', body: 'It cannot be brought back.', label: 'Delete', cls: 'btn-danger'}};
  window.wsBackup = function (verb, name) {
    var ask = WS.pick(BACKUP_ASK, verb, null);
    if (!ask) return;
    window.confirmDialog({title: WS.T(ask.title), icon: 'archive', confirmClass: ask.cls, confirmLabel: WS.T(ask.label),
      bodyText: WS.T(ask.body), onConfirm: function () {
        WS.stepUp(function () {
          WS.say('wb-msg', WS.T('Working…'));
          // Each address written out (not built from `verb`), so the step-up gate reads the restore's.
          var to = verb === 'restore' ? '/websites/' + ID + '/backups/restore' : '/websites/' + ID + '/backups/delete';
          WS.post(to, {name: name}).then(function (d) { if (WS.done(d, 'wb-msg')) loadBackups(); });
        });
      }});
  };

  // ── settings (administrators) ──
  // A field the person changed since it was last filled keeps what they typed: the page reads the site again after
  // every action, and while it is being set up. `el._shown` is what the panel put there (or last saved).
  function held(el) { return el.type === 'checkbox' ? el.checked : el.value; }
  function fill(el, v) {
    if (el._shown !== undefined && held(el) !== el._shown) return;
    if (el.type === 'checkbox') el.checked = v; else el.value = v;
    el._shown = held(el);
  }
  function settingFields() {
    return Array.prototype.slice.call(document.querySelectorAll('[data-limit]'))
      .concat(['wset-log', 'wset-egress', 'wset-note'].map(function (id) { return WS.el(id); }).filter(Boolean));
  }
  function renderSettings(s) {
    var b = WS.el('wset-online');
    if (!b) return;
    b.textContent = WS.T(s.enabled ? 'Take offline' : 'Put online');
    b.dataset.verb = s.enabled ? 'disable' : 'enable';
    WS.el('wset-online-text').textContent = WS.T(s.enabled ? 'This site is online.' : 'This site is offline: the web proxy does not serve it.');
    var l = s.limits || {};
    document.querySelectorAll('[data-limit]').forEach(function (inp) {
      var v = l[inp.getAttribute('data-limit')];
      if (v != null) fill(inp, String(v));
    });
    // A host with no user quotas: how the disk limit is kept there instead.
    WS.el('wset-quota').textContent = s.quota_note || '';
    WS.show('wset-quota', !!s.quota_note);
    fill(WS.el('wset-log'), !!s.access_log);
    var eg = WS.el('wset-egress');      // read-only below a superadmin
    if (eg) { fill(eg, !!s.full_egress); eg.disabled = !WS.can.sup; }
    fill(WS.el('wset-note'), s.customer_note || '');
    window.wsEgressCheck();
  }
  window.wsEgressCheck = function () { var e = WS.el('wset-egress'); WS.show('wset-egress-note', !!(e && e.checked)); };
  window.wsToggleOnline = function () {
    var b = WS.el('wset-online');
    WS.stepUp(function () { WS.siteAct(b.dataset.verb, {}, 'wset-msg'); });
  };
  window.wsSettingsSave = function (e) {
    if (e && e.preventDefault) e.preventDefault();
    var limits = {};
    document.querySelectorAll('[data-limit]').forEach(function (inp) {
      if (inp.value !== '') limits[inp.getAttribute('data-limit')] = Number(inp.value);
    });
    var body = {limits: limits, access_log: WS.el('wset-log').checked, customer_note: WS.el('wset-note').value};
    var eg = WS.el('wset-egress');
    if (eg && !eg.disabled) body.full_egress = eg.checked;
    var sent = settingFields().map(function (f) { return {field: f, value: held(f)}; });
    WS.stepUp(function () {
      WS.say('wset-msg', WS.T('Saving…'));
      WS.siteAct('settings', body, 'wset-msg').then(function (d) {
        // Saved: what was sent is what the panel holds, so the next read fills these fields again.
        if (d && d.success) sent.forEach(function (x) { x.field._shown = x.value; });
      });
    });
  };
  // What Delete removes, the site's databases by name (the list the page last read), each kept as a 30-day copy.
  var siteDbs = null;
  function deleteText() {
    var names = (siteDbs || []).map(function (x) { return String(x.name || ''); }).filter(Boolean);
    if (names.length) return WS.TF('Its files, backups and account are removed for good, and its databases: {names}. A copy of each database is kept on the host for 30 days. Type the website name to confirm.', {names: names.join(', ')});
    if (siteDbs) return WS.T('Its files, backups and account are removed for good. Type the website name to confirm.');
    return WS.T('Its files, databases, backups and account are removed for good. A copy of each database is kept on the host for 30 days. Type the website name to confirm.');
  }
  var siteDomains = [];
  window.wsDelete = function () {
    var box = WS.dnsRemoveBox ? WS.dnsRemoveBox(siteDomains) : null;
    window.confirmDialog({title: WS.T('Delete this website?'), icon: 'trash', confirmClass: 'btn-danger', confirmLabel: WS.T('Delete website'),
      bodyText: deleteText(), bodyNode: box ? box.node : null,
      requireText: F.name, requireLabel: WS.T('Website name'), onConfirm: function () {
        WS.stepUp(function () {
          WS.post('/websites/' + ID + '/delete', {confirm: F.name, dns_delete: !!(box && box.on())}).then(function (d) {
            if (WS.done(d, 'wset-msg')) location.href = WS.safePath(F.listUrl) || WS.url('/');
          });
        });
      }});
  };
  WS.loadBackups = loadBackups;
  WS.onSite(function (d) {
    renderSettings(d.site || {});
    siteDbs = Array.isArray(d.databases) ? d.databases : null;
    siteDomains = (d.domains || []).map(function (x) { return String(x.domain || ''); });
  });
})();

// Start: the panel the address names, then the site's state.
(function () {
  'use strict';
  if (!window.WS || !window.WS.siteId) return;
  var q = /[?&]tab=([a-z]+)/.exec(location.search);
  window.wsTab(q ? q[1] : 'overview');
  window.WS.reload();
})();
