// The Cloudflare DNS card on the Websites list (templates/_website_dns_provider.html), superadmin only. Reads
// GET /websites/dns-provider: {connection: {kind, label, zones, expires, notes, scope, at, by} or null, made: [...],
// outside_on}. Connect, Replace and Disconnect ask for the password again (WS.stepUp). The token is sent once and
// cleared from the field; the page is never sent it back, so it shows a fixed mask (window.SECRET_MASK) instead.
(function () {
  'use strict';
  var WS = window.WS;
  if (!WS || !WS.el('wcf-card')) return;
  var MASK = '••••••••••••';    // i18n-ignore: the same twelve dots as js/secret_field.js
  var st = {replacing: false, connected: false};

  function stateText(c) {
    if (!c) return WS.T('Not connected.');
    var zones = c.zones || [];
    var text = WS.TF('Connected: the panel reaches {n} zone(s): {zones}.', {n: zones.length, zones: zones.join(', ')});
    return c.expires ? text + ' ' + WS.TF('The token expires on {date}.', {date: String(c.expires).slice(0, 10)}) : text;
  }
  function renderNotes(c) {
    var notes = WS.clear(WS.el('wcf-notes'));
    if (notes) ((c && c.notes) || []).forEach(function (n) { notes.appendChild(WS.raw('li', null, String(n))); });
  }
  function render(d) {
    var c = d.connection;
    st.connected = !!c;
    var s = WS.el('wcf-state');
    if (s) s.textContent = stateText(c);
    WS.show('wcf-off', d.outside_on === false);
    renderNotes(c);
    var mask = WS.el('wcf-mask');
    if (mask) mask.textContent = window.SECRET_MASK || MASK;
    WS.show('wcf-saved', !!c && !st.replacing);
    WS.show('wcf-form', !c || st.replacing);
    WS.show('wcf-cancel', !!c && st.replacing);
    renderMade(d.made || []);
  }
  function renderMade(made) {
    var sum = WS.el('wcf-made-sum');
    if (sum) sum.textContent = WS.TF('Records the panel created ({n})', {n: made.length});
    var ul = WS.clear(WS.el('wcf-made'));
    if (!ul) return;
    if (!made.length) { ul.appendChild(WS.node('li', 'text-secondary', WS.T('None.'))); return; }
    made.forEach(function (r) {
      var li = WS.node('li', 'd-flex flex-wrap gap-2 align-items-baseline mb-1');
      li.appendChild(WS.raw('span', 'font-monospace text-break', String(r.type) + ' ' + String(r.name) + ' ' + String(r.content)));
      li.appendChild(r.site ? WS.raw('span', 'text-secondary', String(r.site)) : WS.node('span', 'text-secondary', WS.T('(its website is gone)')));
      li.appendChild(WS.button(WS.T('Delete'), 'trash', 'wsCfDelete', [Number(r.id)], 'btn-outline-danger'));
      ul.appendChild(li);
    });
  }
  function load() { WS.get('/websites/dns-provider').then(function (d) { if (d && d.success) render(d); }); }

  window.wsCfConnect = function (e) {
    if (e) e.preventDefault();
    var inp = WS.el('wcf-token');
    var value = inp ? inp.value.trim() : '';
    if (!value) return;
    WS.stepUp(function () {
      WS.say('wcf-msg', WS.T('Checking the token with Cloudflare…'));
      WS.post('/websites/dns-provider/connect', {kind: 'cloudflare', credential: value}).then(function (d) {
        if (inp) inp.value = '';
        if (WS.done(d, 'wcf-msg')) { st.replacing = false; render(d); }
      });
    });
  };
  window.wsCfReplace = function () { st.replacing = true; WS.show('wcf-saved', false); WS.show('wcf-form', true); WS.show('wcf-cancel', true); };
  window.wsCfCancel = function () { st.replacing = false; var i = WS.el('wcf-token'); if (i) i.value = ''; load(); };
  window.wsCfDisconnect = function () {
    window.confirmDialog({title: WS.T('Disconnect Cloudflare?'), icon: 'x-circle', confirmClass: 'btn-danger', confirmLabel: WS.T('Disconnect'),
      bodyText: WS.T('The panel forgets the API token and creates no more records. The records it created stay in Cloudflare, listed here so you can delete them later.'),
      onConfirm: function () {
        WS.stepUp(function () {
          WS.post('/websites/dns-provider/disconnect', {}).then(function (d) { if (WS.done(d, 'wcf-msg')) render(d); });
        });
      }});
  };
  window.wsCfDelete = function (rowId) {
    window.confirmDialog({title: WS.T('Delete this record from Cloudflare?'), icon: 'trash', confirmClass: 'btn-danger', confirmLabel: WS.T('Delete'),
      bodyText: WS.T('A domain that still uses it stops pointing here.'),
      onConfirm: function () {
        WS.post('/websites/dns-provider/records/delete', {id: rowId}).then(function (d) { if (WS.done(d, 'wcf-msg')) render(d); });
      }});
  };
  load();
})();
