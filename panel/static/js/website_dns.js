// A website's Domains tab, for a superadmin with Cloudflare connected (routes/websites_dns.py): what Cloudflare has
// for each domain (type, content, proxied; a warning when it does not point here), and buttons that create the
// A/AAAA records or the ownership TXT record there. Every change is shown first (POST .../dns-provider/plan, which
// changes nothing) and made only on Confirm (POST .../dns-provider/apply). A record already at the name that points
// elsewhere is listed with its own box: it is deleted only when that box is ticked (and the password asked again).
// Removing a domain or the site offers to delete the records the panel made (WS.dnsRemoveBox, used by
// js/website_site.js).
(function () {
  'use strict';
  var WS = window.WS;
  if (!WS || !WS.siteId || !WS.can || !WS.can.sup) return;
  var ID = WS.siteId;
  var st = {view: null, made: {}, busy: false};
  var SERVED = ['matching', 'cdn'];

  function path(verb) { return '/websites/' + ID + '/dns-provider' + (verb ? '/' + verb : ''); }
  function recText(r) {
    return String(r.type || '') + ' ' + String(r.content || '') + (r.proxied ? ' · ' + WS.T('proxied') : '');
  }
  function byDomain(domain) {
    var all = (st.view && st.view.domains) || [];
    for (var i = 0; i < all.length; i++) if (all[i].domain === domain) return all[i];
    return null;
  }
  // The domain's line: its records at Cloudflare, each marked when the panel made it; the warning; the reason when
  // Cloudflare could not say.
  function fill(box, dm) {
    WS.clear(box);
    var v = byDomain(dm.domain);
    if (!v) return;
    if (v.error) { box.appendChild(WS.raw('div', 'small text-warning text-break', v.error)); return; }
    var line = WS.node('div', 'small text-secondary text-break');
    line.appendChild(WS.node('span', 'fw-semibold', WS.T('In Cloudflare:')));
    var recs = v.records || [];
    if (!recs.length) line.appendChild(WS.node('span', 'ms-1', WS.T('no record')));
    recs.forEach(function (r, i) {
      line.appendChild(document.createTextNode(i ? '; ' : ' '));
      line.appendChild(WS.raw('span', 'font-monospace', recText(r)));
      if (r.made) line.appendChild(WS.node('span', 'ms-1 ws-chip', WS.T('made by the panel')));
    });
    box.appendChild(line);
    if (v.warning) box.appendChild(WS.raw('div', 'small text-warning text-break', v.warning));
    var row = WS.node('div', 'd-flex flex-wrap gap-2 mt-1');
    if (SERVED.indexOf(dm.dns_state) < 0 || v.warning) {
      row.appendChild(WS.button(WS.T('Create the DNS record in Cloudflare'), 'cloud-plus', 'wsDnsPlan', ['address', Number(dm.id)]));
    }
    if (dm.owner_record) {
      row.appendChild(WS.button(WS.T('Create the TXT record in Cloudflare'), 'cloud-plus', 'wsDnsPlan', ['ownership', Number(dm.id)]));
    }
    if (row.childNodes.length) box.appendChild(row);
  }
  WS.dnsRow = function (li, dm) {
    var box = WS.node('div', 'ws-dns-cf mt-1');
    box.setAttribute('data-dns-domain', String(dm.domain || ''));
    box.dm = dm;
    li.appendChild(box);
    if (st.view) fill(box, dm);
  };
  function fillAll() {
    document.querySelectorAll('[data-dns-domain]').forEach(function (box) { if (box.dm) fill(box, box.dm); });
  }
  function load() {
    WS.get(path('')).then(function (d) {
      if (!d || !d.success || !d.connected) { st.view = null; st.made = {}; return; }
      st.view = d;
      st.made = d.made || {};
      fillAll();
      if ((d.domains || []).some(function (x) { return x.ownership_deleted; })) WS.reload();
    });
  }

  // The dry run in a dialog: the records to create, the ones already there, and each one in the way with its box.
  function planNode(plan, kind) {
    var wrap = WS.node('div', 'small');
    var zone = WS.node('div', 'mb-1');
    zone.appendChild(WS.node('span', 'text-secondary', WS.T('Zone')));
    zone.appendChild(WS.raw('code', 'ms-1', String(plan.zone || '')));
    wrap.appendChild(zone);
    function list(title, recs, cls) {
      if (!recs.length) return;
      wrap.appendChild(WS.node('div', 'fw-semibold mt-1', title));
      var ul = WS.node('ul', 'mb-1 ' + (cls || ''));
      recs.forEach(function (r) { ul.appendChild(WS.raw('li', 'font-monospace text-break', String(r.type) + ' ' + String(plan.name) + ' ' + String(r.content))); });
      wrap.appendChild(ul);
    }
    list(WS.T('To create'), plan.create || []);
    list(WS.T('Already there'), plan.present || [], 'text-secondary');
    var ticks = [];
    if ((plan.in_the_way || []).length) {
      wrap.appendChild(WS.node('div', 'fw-semibold mt-1 text-warning', WS.T('In the way: these point somewhere else. Nothing is created unless you tick each one to delete.')));
      plan.in_the_way.forEach(function (r) {
        var lab = WS.node('label', 'form-check d-block');
        var cb = document.createElement('input');
        cb.type = 'checkbox';
        cb.className = 'form-check-input';
        cb.value = String(r.id);
        lab.appendChild(cb);
        lab.appendChild(WS.raw('span', 'form-check-label font-monospace text-break', recText(r)));
        if (!r.made) lab.appendChild(WS.node('span', 'ms-1 text-secondary', WS.T('(not made by the panel)')));
        wrap.appendChild(lab);
        ticks.push(cb);
      });
    }
    var proxied = null;
    if (kind === 'address' && (plan.create || []).length) {
      var p = WS.node('label', 'form-check d-block mt-2');
      proxied = document.createElement('input');
      proxied.type = 'checkbox';
      proxied.className = 'form-check-input';
      proxied.checked = true;
      p.appendChild(proxied);
      p.appendChild(WS.node('span', 'form-check-label', WS.T('Proxied through Cloudflare (orange cloud)')));
      wrap.appendChild(p);
      wrap.appendChild(WS.node('div', 'form-text mt-0', WS.T('Proxied hides this host\'s address. The domain then also needs its ownership TXT record before it is served.')));
    }
    return {node: wrap, ticks: ticks, proxied: proxied};
  }
  function apply(kind, domainId, ui) {
    var del = ui.ticks.filter(function (c) { return c.checked; }).map(function (c) { return c.value; });
    var body = {id: domainId, kind: kind, proxied: !!(ui.proxied && ui.proxied.checked), delete: del};
    var go = function () {
      WS.say('wd-msg', WS.T('Working…'));
      WS.post(path('apply'), body).then(function (d) {
        WS.done(d, 'wd-msg');
        WS.reload();
      });
    };
    if (del.length) WS.stepUp(go); else go();
  }
  window.wsDnsPlan = function (kind, domainId) {
    if (st.busy) return;
    st.busy = true;
    WS.say('wd-msg', WS.T('Asking Cloudflare…'));
    WS.post(path('plan'), {id: domainId, kind: kind}).then(function (d) {
      st.busy = false;
      if (!d || !d.success) { WS.done(d, 'wd-msg'); return; }
      WS.say('wd-msg', '');
      var plan = d.plan || {};
      var ui = planNode(plan, kind);
      var nothing = !(plan.create || []).length;
      window.confirmDialog({title: WS.T(kind === 'ownership' ? 'Create the TXT record in Cloudflare?' : 'Create the DNS record in Cloudflare?'),
        icon: 'cloud-plus', confirmLabel: WS.T(nothing ? 'Close' : 'Create'), bodyNode: ui.node,
        onConfirm: function () { if (!nothing) apply(kind, domainId, ui); }});
    });
  };

  // For a removal: a box (ticked) to delete the records the panel made for `domains` too; null when it made none.
  WS.dnsRemoveBox = function (domains) {
    var n = 0;
    (domains || []).forEach(function (x) { n += Number(st.made[x] || 0); });
    if (!n) return null;
    var lab = WS.node('label', 'form-check d-block small mt-2');
    var cb = document.createElement('input');
    cb.type = 'checkbox';
    cb.className = 'form-check-input';
    cb.checked = true;
    lab.appendChild(cb);
    lab.appendChild(WS.node('span', 'form-check-label', WS.TF('Also delete the {n} DNS record(s) the panel created in Cloudflare (a record another website still uses is kept)', {n: n})));
    return {node: lab, on: function () { return cb.checked; }};
  };
  WS.onSite(function () { load(); });
})();
