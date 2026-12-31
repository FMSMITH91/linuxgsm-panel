function titleCase(s){ return s ? s.charAt(0).toUpperCase()+s.slice(1) : ''; }

// Client-side filter of the server list (name / short name / type / connect address).
// Hides remote cards with no matching rows, and shows an empty-state when nothing matches.
// Tag ids currently toggled on in the filter bar. Deliberately not persisted: a filter is a
// momentary lens, and a saved one would leave a user staring at a half-empty dashboard after a
// week away with no memory of why.
var _tagFilter = [];

// Toggle one tag in the filter, then re-run the single filter pass below so tag + text compose.
window.toggleTagFilter = function(tagId, btn){
  var at = _tagFilter.indexOf(tagId);
  if (at === -1) _tagFilter.push(tagId); else _tagFilter.splice(at, 1);
  var on = at === -1;
  btn.classList.toggle('active', on);
  btn.setAttribute('aria-pressed', on ? 'true' : 'false');
  filterServers();
};

// A tag that no longer exists leaves the filter: deleting the tag the filter was on stripped its
// chips from every row, and the next filter pass hid every server behind a button for a tag that
// was gone. Called by server_tags.js's deleteTag; re-runs the filter pass.
window.dropTagFilter = function(tagId){
  var at = _tagFilter.indexOf(tagId);
  if (at !== -1) _tagFilter.splice(at, 1);
  document.querySelectorAll('.tag-filter[data-tag-id="' + tagId + '"]').forEach(function(b){ b.remove(); });
  filterServers();
};

function rowHasEveryTag(tr){
  if (!_tagFilter.length) return true;
  var have = Array.prototype.map.call(tr.querySelectorAll('.tag-chip'),
                                      function(c){ return Number.parseInt(c.getAttribute('data-tag-id'), 10); });
  // AND, not OR: picking "production" + "modded" should narrow to servers that are both, which is
  // what makes the filter useful as a bulk-action selector.
  return _tagFilter.every(function(id){ return have.indexOf(id) !== -1; });
}

function filterServers(){
  var input = document.getElementById('srv-search');
  var q = input ? input.value.trim().toLowerCase() : '', anyVisible = false;
  document.querySelectorAll('.server-remote-card').forEach(function(card){
    var cardHas = false;
    card.querySelectorAll('tbody tr').forEach(function(tr){
      // An install-progress row belongs to the server above it: it carries no name and no tags, so
      // matching it on its own text would hide it whenever a filter was active and show it when
      // the server it describes was hidden. It follows its server instead.
      if (tr.hasAttribute('data-progress-for')) return;
      var match = (!q || tr.textContent.toLowerCase().indexOf(q) !== -1) && rowHasEveryTag(tr);
      tr.style.display = match ? '' : 'none';
      var prog = card.querySelector('tr[data-progress-for="' + tr.getAttribute('data-server-id') + '"]');
      if (prog) prog.style.display = match ? '' : 'none';
      // ...and so does its failed-install banner, which sits above the table (dashboard.html):
      // a filter that hid the row left its reason, Retry and Remove showing beside other servers.
      var failed = card.querySelector('.install-failed[data-server-id="' + tr.getAttribute('data-server-id') + '"]');
      if (failed) failed.style.display = match ? '' : 'none';
      if(match) cardHas = true;
    });
    card.style.display = cardHas ? '' : 'none';
    if(cardHas) anyVisible = true;
  });
  var none = document.getElementById('srv-none');
  // Show the empty-state when EITHER lens is active and matched nothing — a tag filter that hides
  // everything used to leave a blank page with no explanation.
  if(none) none.style.display = ((q || _tagFilter.length) && !anyVisible) ? '' : 'none';
}

// Tick every row the current filters leave visible, so "filter by tag, then act on all of them" is
// two clicks. The bulk endpoint still re-checks the action permission and per-server access, so
// this only ever selects rows the user can already see and act on.
window.selectAllShown = function(){
  document.querySelectorAll('.srv-check').forEach(function(cb){
    var tr = cb.closest('tr');
    cb.checked = !!(tr && tr.style.display !== 'none');
  });
  updateBulkBar();
};

// The set of game-server ids currently rendered on this page (sorted, comma-joined),
// so we can detect when another user has added or removed one.
function renderedServerIds() {
  return Array.prototype.map.call(document.querySelectorAll('[id^="status-"]'),
    function(el){ return el.id.slice('status-'.length); }).sort().join(',');
}
var _serverIdsBaseline = null;
// A changed set is adopted as the baseline only once the swap has put it on the page. It was adopted
// when the swap was ASKED: a swap that failed (a network blip, the panel restarting, an expired
// session's login page) left the new server missing, and a removed one listed, until a reload — every
// later poll agreed with the baseline and never asked again. A swap is in flight for up to 20 s (one
// at a time), then asked again; five tries per set, then the set is adopted as it used to be, so a
// page that can never render it does not re-fetch itself every 8 s.
var _r20cIdsAsked = null, _r20cIdsTries = 0, _r20cIdsAt = 0;
function _r20cIdsChanged(liveIds) {
  if (liveIds !== _r20cIdsAsked) { _r20cIdsAsked = liveIds; _r20cIdsTries = 0; _r20cIdsAt = 0; }
  if (_r20cIdsAt && Date.now() - _r20cIdsAt < 20000) return false;   // one in flight: let it land
  if (_r20cIdsTries >= 5) { _serverIdsBaseline = liveIds; _r20cIdsAsked = null; return false; }
  _r20cIdsTries++;
  _r20cIdsAt = Date.now();
  window.refreshSection('#server-cards', 'afterDashRefresh');
  return true;
}
// After any swap of #server-cards: adopt the asked set if the page now shows it; if not (the fetch
// came back as some other page), the next poll asks again.
function _r20cIdsLanded() {
  if (_r20cIdsAsked === null) return;
  _r20cIdsAt = 0;
  if (renderedServerIds() === _r20cIdsAsked) { _serverIdsBaseline = _r20cIdsAsked; _r20cIdsAsked = null; }
}

// Live status: update the count tiles + each server row's status cell.
function refreshStatus() {
  fetch(MOUNT + '/api/servers')
    .then(r => r.json())
    .then(data => {
      // If the set of servers changed underneath us (another user installed/uninstalled one), the
      // rows are server-rendered — pull the fresh cards into #server-cards in place (no reload).
      var liveIds = data.map(function(s){ return String(s.id); }).sort().join(',');
      if (_serverIdsBaseline !== null && liveIds !== _serverIdsBaseline && _r20cIdsChanged(liveIds)) return;
      _dashShowCounts(data);
      // The "+N installing or failed" line under Offline. It was rendered once by the template
      // and never touched again, so as servers finished installing the three tiles above moved to
      // agree while this one kept claiming the old count — the tile contradicting its own
      // arithmetic, which is the confusion the comment beside it says it exists to prevent.
      // Hidden rather than removed when it reaches zero, so it can come back without a reload.
      // Only FAILED is counted here. An install in progress is the panel doing what it was asked
      // to, and its progress sits inline under the server itself — a second, vaguer mention under
      // the Offline tile was noise about something already on screen.
      var failed = data.filter(function(s){ return s.status === 'failed'; }).length;
      var oo = document.getElementById('offline-other');
      if (oo) {
        // Count and word in separate elements: base.html's walker matches a text node's EXACT
        // text against the catalog, so "+1 failed" in one node can never be translated.
        oo.textContent = '';
        if (failed) {
          var num = document.createElement('span');
          num.setAttribute('data-no-i18n', '');
          num.textContent = '+' + failed;
          var word = document.createElement('span');
          word.textContent = 'failed';
          oo.appendChild(num);
          oo.appendChild(document.createTextNode(' '));
          oo.appendChild(word);
        }
        oo.className = 'small mt-1 text-warning';
        oo.hidden = !failed;
      }
      // The failed-install banner is rendered by the SERVER, per host, so when an install FAILS
      // while you are watching, the status cell flips to "Failed" and the explanation — the
      // reason, Retry, Remove — does not appear until a manual reload. Which is what it looked
      // like: a row saying Failed and nothing to act on, until you pressed refresh.
      //
      // So compare the failed set the API reports against the banners actually on screen, and
      // re-render the card region when they disagree. It settles after one pass (the banners then
      // match), so this cannot loop, and a dashboard with nothing failed never fetches at all.
      _dashResyncFailedBanners(data);
      // Total online / total capacity = sums of the known per-server values (unknowns excluded).
      var totalPlayers = data.reduce(function(a, s){ return a + (typeof s.players === 'number' ? s.players : 0); }, 0);
      var totalMax = data.reduce(function(a, s){ return a + (typeof s.max_players === 'number' ? s.max_players : 0); }, 0);
      var tp = document.getElementById('total-players');
      if (tp) tp.innerHTML = '<i class="bi bi-people-fill text-info"></i> ' + totalPlayers + (totalMax > 0 ? ' / ' + totalMax : '');  // nosemgrep
      data.forEach(_dashSyncServer);
    })
    .catch(() => {});
}

// The tiles: how many servers are online, offline, and in all.
function _dashShowCounts(data) {
  var online = data.filter(s => s.status === 'online').length;
  var offline = data.filter(s => s.status === 'offline').length;
  var oc = document.getElementById('online-count');
  var fc = document.getElementById('offline-count');
  var tc = document.getElementById('total-servers');
  if (oc) oc.innerHTML = '<span class="status-dot status-online"></span> ' + online;  // nosemgrep
  if (fc) fc.innerHTML = '<span class="status-dot status-offline"></span> ' + offline;  // nosemgrep
  if (tc) tc.textContent = data.length;
}

// Re-render the card region when the failed set the API reports is not the set of failed-install
// banners on screen. Why that is needed is at the call, in refreshStatus.
//
// A few tries per failed set, not one per poll: this assumes the template renders one banner for
// every server the API calls failed. If a later template change gated a banner (by permission, by
// host), the two would never agree, and every 8 s poll would re-fetch the whole dashboard. Three
// tries leave room for a re-render whose fetch failed; agreement starts the count again.
var _r12c_failedAsked = null, _r12c_failedTries = 0;
function _dashResyncFailedBanners(data) {
  var failedNow = data.filter(function(s){ return s.status === 'failed'; })
                      .map(function(s){ return String(s.id); }).sort().join(',');
  var failedShown = Array.prototype.map
    .call(document.querySelectorAll('.install-failed[data-server-id]'),
          function(el){ return el.getAttribute('data-server-id'); }).sort().join(',');
  // In agreement again, the next disagreement is new (a reinstall that fails again).
  if (failedNow === failedShown) _r12c_failedAsked = null;
  else if (failedNow !== _r12c_failedAsked) { _r12c_failedAsked = failedNow; _r12c_failedTries = 0; }
  if (failedNow !== failedShown && _r12c_failedTries < 3
      && document.getElementById('server-cards') && window.refreshSection) {
    _r12c_failedTries++;
    // With the after-hook, same as the other #server-cards swap above. Without it the region
    // comes back re-rendered but un-re-armed: a filter the user has typed stops applying (every
    // row reappears) and host-card dragging stops working, until a reload. The swap replaces
    // the tbody elements, so whatever was bound to the old ones is gone.
    window.refreshSection('#server-cards', 'afterDashRefresh');
  }
}

// One server's row, from one poll: players, status, connect address and in-game name, then the
// row's sort keys and controls - in the order the poll has always done them.
function _dashSyncServer(s) {
  _dashPlayersCell(s);
  var cell = _dashStatusCell(s);
  _dashConnectCell(s);
  // In-game server name (the hostname players see), from gamedig. textContent, never innerHTML,
  // so a hostile server name can't inject markup. Keep the old value when none is reported.
  var nm = document.getElementById('game-name-' + s.id);
  if (nm && s.game_name && nm.textContent !== s.game_name) nm.textContent = s.game_name;
  // Keep the row's sort keys in sync with live status/players so a re-sort reflects reality.
  var row = cell ? cell.closest('tr') : null;
  if (row) _dashSyncRow(row, s);
}

// The same shape dashboard.html renders: the count, " / max" when known, and the word the phone
// card shows in place of the Players header (d-lg-none, so a wider screen never draws it). The word
// is English and a whole catalog key, so i18n.js's observer translates it as it lands, as it does
// the status cell's. Singular only for one player with no cap: "1 / 20 players" reads as a share.
function _dashPlayersCell(s) {
  var pcell = document.getElementById('players-' + s.id);
  if (pcell) {
    // One expression over s's own fields, as before: tests/html_sink_baseline.json allows this sink
    // by the names it reads, and the counts are numbers (typeof-checked), never markup.
    pcell.innerHTML = (typeof s.players === 'number')  // nosemgrep
      ? '<i class="bi bi-people-fill text-secondary"></i> ' + s.players + (typeof s.max_players === 'number' && s.max_players > 0 ? ' / ' + s.max_players : '')
        + ' <span class="d-lg-none dash-m-unit">'
        + (s.players === 1 && !(typeof s.max_players === 'number' && s.max_players > 0) ? 'player' : 'players') + '</span>'
      : '<span class="text-secondary">—</span>';
  }
}

// A tap on an action inside a server's "more" menu (the popover a narrow phone row folds its
// secondary buttons into) closes the menu. A popover sits in the top layer, above every z-index, so
// left open it would cover the confirm dialog Uninstall opens and the tag picker. A link navigates
// away regardless. Guarded: a browser without popovers has no hidePopover, and shows them inline.
function _dmbCloseMoreMenu(e) {
  var hit = e.target && e.target.closest ? e.target.closest('a, button') : null;
  var menu = hit ? hit.closest('.dash-more') : null;
  if (menu && typeof menu.hidePopover === 'function' && menu.matches(':popover-open')) menu.hidePopover();
}
document.addEventListener('click', _dmbCloseMoreMenu);

// Repaints the status cell when the status changed, and returns the cell (null when the row has
// none) - the row's other updates find their row through it.
function _dashStatusCell(s) {
  var cell = document.getElementById('status-' + s.id);
  if (cell && cell.dataset.status !== s.status) {
    cell.dataset.status = s.status;
    var cls = (s.status === 'online' || s.status === 'offline') ? s.status : 'unknown';
    cell.innerHTML = '<span class="status-dot status-' + cls + '"></span> ' + titleCase(s.status);  // nosemgrep
  }
  return cell;
}

function _dashConnectCell(s) {
  var conn = document.getElementById('connect-' + s.id);
  var key = (s.connect || '') + '|' + (s.connect_url || '');
  if (conn && s.connect && conn.dataset.addr !== key) {
    conn.dataset.addr = key;
    // Build via textContent + a listener (NOT innerHTML with the raw address) so a
    // hostile connect address can't inject HTML/script into the dashboard.
    conn.textContent = '';
    var code = document.createElement('button');
    code.type = 'button';
    code.className = 'btn-plain font-monospace text-info dash-connect-code';
    code.setAttribute('data-no-i18n', '');
    code.title = t('Click to copy');   // through t(): the translator leaves an address, and its title, alone
    code.setAttribute('data-i18n-title', 'Click to copy');   // ...and setLang renders it again
    code.textContent = s.connect;
    code.addEventListener('click', function(){ copyAddr(s.connect); });
    conn.appendChild(code);
    // One-click join link (steam://connect/…) for games that support it.
    if (s.connect_url) {
      var join = document.createElement('a');
      join.className = 'btn btn-success btn-sm py-0 px-1 ms-2 join-link';
      join.style.fontSize = '.7rem';
      join.rel = 'noopener';
      join.title = 'Launch the game and join (on phones, taps to copy the address)';
      join.href = s.connect_url;   // href property assignment — no HTML parsing
      if (s.connect) join.setAttribute('data-addr', s.connect);  // touch fallback: copy addr
      join.innerHTML = '<i class="bi bi-box-arrow-in-right"></i> Join';
      conn.appendChild(join);
    }
  }
}

function _dashSyncRow(row, s) {
  row.setAttribute('data-status', s.status);
  row.setAttribute('data-players', typeof s.players === 'number' ? s.players : -1);
  // Disable start/restart/stop + console while a server is installing/configuring (or not
  // installed yet), and re-enable them live the moment it's ready — no page reload needed.
  var busy = !s.installed || s.status === 'installing' || s.status === 'configuring';
  row.querySelectorAll('.srv-ctl').forEach(function(b){ b.disabled = busy; });
  // Files & Config is NOT gated the same way: its LinuxGSM config exists even when the
  // install failed, and that page is where the usual causes are fixed. Same rule the
  // template renders with.
  var link = function(sel, off){
    var a = row.querySelector(sel);
    if (!a) return;
    a.classList.toggle('disabled', off);
    if (off) { a.setAttribute('tabindex', '-1'); a.setAttribute('aria-disabled', 'true'); }
    else { a.removeAttribute('tabindex'); a.removeAttribute('aria-disabled'); }
  };
  link('.srv-console', busy);
  link('.srv-files', busy && s.status !== 'failed');
}

// Click-to-sort a single host card's table (the dashboard is already grouped by host into cards, so
// each card sorts its own servers). Toggles asc/desc per column; players numeric, others
// case-insensitive. Rows are moved with appendChild — cells keep their ids so the poller still finds
// them.
window.sortDashCol = function(key, btn){
  var table = btn.closest('table'); if (!table) return;
  var tb = table.querySelector('tbody'); if (!tb) return;
  var dir = (table.dataset.sortKey === key) ? -(Number.parseInt(table.dataset.sortDir || '1', 10)) : 1;
  table.dataset.sortKey = key; table.dataset.sortDir = String(dir);
  // Sort the SERVER rows only, then re-attach each progress row under its own server. Sorting
  // every `tr` sent the progress rows (which carry no data-name/status/players) to one end, away
  // from the server they describe.
  Array.prototype.slice.call(tb.querySelectorAll('tr[data-server-id]')).sort(function(a, b){
    if (key === 'players') {
      return ((Number.parseInt(a.getAttribute('data-players'), 10)) - (Number.parseInt(b.getAttribute('data-players'), 10))) * dir;
    }
    return (a.getAttribute('data-' + key) || '').localeCompare(b.getAttribute('data-' + key) || '', undefined, {sensitivity: 'base', numeric: true}) * dir;
  }).forEach(function(r){
    tb.appendChild(r);
  });
  reattachProgressRows(tb);
  table.querySelectorAll('th[data-sortkey]').forEach(function(h){
    var c = h.querySelector('.dash-caret'), on = h.getAttribute('data-sortkey') === key;
    h.setAttribute('aria-sort', on ? (dir > 0 ? 'ascending' : 'descending') : 'none');
    if (c) c.textContent = on ? (dir > 0 ? ' ▲' : ' ▼') : '';
  });
};
_serverIdsBaseline = renderedServerIds();   // what this page was rendered with
refreshStatus();              // populate status + connect immediately
pollWhenVisible(refreshStatus, 8000);

// Live resource metrics (per-host CPU/RAM/disk in each card header + the summary tile, and per-server
// CPU/RAM/uptime in the Resources column). Heavier than the status feed (an SSH sample per server),
// so it polls on a slower cadence.
function _fmtUptimeShort(s){
  s = Math.max(0, Math.trunc(s) || 0);   // `|| 0`: as `s|0` did, a NaN reads as 0 seconds
  var d = Math.floor(s/86400), h = Math.floor((s%86400)/3600), m = Math.floor((s%3600)/60);
  return d ? (d+'d '+h+'h') : (h ? (h+'h '+m+'m') : (m+'m'));
}
// The three ways a host card can read, kept as data because the dashboard template renders the
// SAME three and the two must not drift — tests/unit gates them against each other.
var HOST_REACH = {
  yes:     {cls: 'bg-success',   text: 'Reachable',
            title: 'The panel can reach this host over SSH'},
  no:      {cls: 'bg-danger',    text: 'Unreachable',
            title: 'The panel cannot reach this host over SSH — the servers below show their last known state'},
  unknown: {cls: 'bg-secondary', text: 'Checking…',
            title: 'The panel has not checked this host yet — the first check runs shortly after startup'}
};
// The panel's own machine (data-local on its badge) is read through the local transport, not SSH.
var _R20C_LOCAL_REACH = {
  yes: 'The panel is running on this host',
  no:  'The panel\'s last check of this host failed — the servers below show their last known state'
};
function paintHostReach(rid, h){
  var b = document.getElementById('host-reach-' + rid);
  // No entry for this host means the endpoint did not speak about it. Saying nothing is right:
  // the badge keeps whatever the server rendered rather than being downgraded on a hunch.
  if(!b || !h) return;
  var key = h.reachable ? 'yes' : (h.probed ? 'no' : 'unknown'), st = HOST_REACH[key];
  b.className = 'badge ' + st.cls;
  // textContent, not innerHTML: i18n.js's observer translates the new text node, and the title
  // attribute, on its own. Setting English here is what makes the swapped badge localised too.
  b.textContent = st.text;
  b.setAttribute('title', (b.hasAttribute('data-local') && _R20C_LOCAL_REACH[key]) || st.title);
}
function refreshMetrics(){
  fetch(MOUNT + '/api/dashboard/metrics').then(function(r){ return r.ok ? r.json() : null; })
    .then(function(d){
      if(!d) return;
      var hosts = d.hosts || {}, servers = d.servers || {}, summary = null;
      // Driven by what is ON THE PAGE, not by what the payload happens to carry. A host that
      // stops answering vanishes from `hosts`, and iterating the payload's own keys therefore
      // never reached its card — so its CPU/RAM/Disk line stayed frozen at the last reading,
      // beside a summary tile that had already fallen back to "—". Measured in a live panel:
      // "CPU 12.5% · RAM 40.1% · Disk 55.2%" survived a payload with no hosts at all.
      Array.prototype.forEach.call(document.querySelectorAll('[id^="host-metrics-"]'), function(el){
        var rid = el.id.substring('host-metrics-'.length), h = hosts[rid];
        el.textContent = (h && h.metrics)
          ? tf('CPU {cpu}% · RAM {ram}% · Disk {disk}%', {cpu: h.cpu, ram: h.ram_pct, disk: h.disk_pct})
          : '';
        if(h && h.metrics && (h.local || summary === null)) summary = h;
        paintHostReach(rid, h);
      });
      var sum = document.getElementById('host-summary');
      if(sum) sum.innerHTML = summary  // nosemgrep
        ? '<i class="bi bi-cpu text-info"></i> ' + summary.cpu + '% · ' + summary.ram_pct + '%'
        : '<i class="bi bi-cpu text-info"></i> <span class="text-secondary">—</span>';
      // Same reasoning as the host line above: a server whose host went quiet drops out of the
      // payload entirely, and its Resources cell used to keep the last CPU/RAM it was given —
      // with an uptime that no longer advanced. Walk the CELLS, so absent means "—".
      Array.prototype.forEach.call(document.querySelectorAll('[id^="res-"]'), function(cell){
        var sid = cell.id.substring('res-'.length), s = servers[sid];
        // These ids are res-<server id> and nothing else. The prefix is short enough that an
        // unrelated id could grow into it one day (this page already sits a keystroke away from
        // "res-ult"), and blanking someone else's element would be a silent, puzzling bug.
        if(!/^[0-9]+$/.test(sid)) return;
        cell.innerHTML = (s && s.up)  // nosemgrep
          ? ('<i class="bi bi-cpu"></i> ' + s.cpu + '% · ' + s.ram_mb + ' MB'
             + (s.uptime ? ' · <span title="Uptime"><i class="bi bi-clock"></i> ' + _fmtUptimeShort(s.uptime) + '</span>' : ''))
          : '<span class="text-secondary">—</span>';
        var mapEl = document.getElementById('map-' + sid);
        if(mapEl){
          // The map name is whatever the QUERIED GAME SERVER reports, so it is escaped.
          if(s && s.up && s.map){ mapEl.innerHTML = '<i class="bi bi-geo-alt"></i> ' + escapeHtml(s.map);  // nosemgrep
            mapEl.classList.remove('d-none'); }
          else { mapEl.classList.add('d-none'); }
        }
      });
    }).catch(function(){});
}
refreshMetrics();
pollWhenVisible(refreshMetrics, 10000);
// Instant reaction when another user adds/removes a server (poll above is the fallback).
if (window.onServersChanged) onServersChanged(refreshStatus);

// After #server-cards is swapped in place (a server appeared/disappeared elsewhere), re-apply the
// search filter and repaint live statuses/connect cells onto the fresh rows — no full-page reload.
// Bind drag to every reorderable region on this page. Same save path as the arrow buttons, so a
// dragged order is server-rendered afterwards exactly like a clicked one.
function bindDragRegions(){
  if (!window.makeSortable) return;
  makeSortable(document.getElementById('dash-tiles'),
               {itemSelector: '[data-panel]', axis: 'x', onDrop: saveHostOrder});
  makeSortable(document.getElementById('server-cards'),
               {itemSelector: '.server-remote-card', axis: 'y', onDrop: saveHostOrder});
  document.querySelectorAll('.server-remote-card tbody').forEach(function(tb){
    makeSortable(tb, {itemSelector: 'tr[data-server-id]', axis: 'y',
                      onDrop: function(){ reattachProgressRows(tb); saveHostOrder(); }});
  });
}

window.afterDashRefresh = function(){
  // FIRST, before anything reads the boxes: the swap replaced every row checkbox with an unticked
  // one, while both bulk bars live OUTSIDE #server-cards and kept their "N selected" and their
  // buttons — which then found nothing checked and did nothing, with no message at all.
  restoreBulkSelection();
  paintTagChips();   // the new chips carry their colour only as data-tag-color
  // The swap took every install-progress row with the old tbody. A live one comes back on the next
  // poll; an ending ("Installed, with a warning", shown nowhere else) has no poll to bring it back,
  // so install_progress.js puts it back now — before the filter, which hides it with its server.
  if (window._r34c_ipRedraw) window._r34c_ipRedraw();
  if (typeof filterServers === 'function') filterServers();
  _r20cIdsLanded();   // before refreshStatus, which compares against the baseline
  refreshStatus();
  // #server-cards itself survives a refreshSection (only its innerHTML is replaced), so its own
  // listener persists — but the tbody elements inside are new objects and need binding again.
  bindDragRegions();
};

// ── Per-user host-card order ────────────────────────────────────────────────────────────────
// The server renders the saved order, so this only has to (a) move the node for instant feedback
// and (b) persist the new order. #server-cards is swapped wholesale by refreshSection() on a poll
// or another user's install, and the replacement HTML already carries the saved order — which is
// why nothing here needs re-applying afterwards.
var _orderSaveTimer = null;

function hostCards(){
  // #srv-none is a sibling sentinel inside #server-cards — never treat it as a host card.
  return Array.prototype.slice.call(document.querySelectorAll('#server-cards > .server-remote-card'));
}

// Both orders are sent together on any change: they are one layout, the endpoint validates each
// key independently, and sending both keeps them from drifting apart if a save is ever dropped.
// ── Movable panels (the stat tiles today; any [data-region] container tomorrow) ─────────────────
// A region is a container with data-region; its children carry data-panel="<key>". The SERVER
// renders the saved order — this only moves the node for instant feedback and persists the result.
function collectPanels(){
  var panels = {}, hidden = {};
  document.querySelectorAll('[data-region]').forEach(function(region){
    var key = region.getAttribute('data-region');
    panels[key] = Array.prototype.slice.call(region.querySelectorAll(':scope > [data-panel]'))
      .map(function(el){ return el.getAttribute('data-panel'); });
    // Hidden keys live on the restore bar, not in the region — they are not rendered at all.
    var bar = document.getElementById(region.id + '-hidden');
    hidden[key] = bar ? Array.prototype.slice.call(bar.querySelectorAll('[data-action="showPanel"]'))
      .map(function(b){ return JSON.parse(b.getAttribute('data-args'))[1]; }) : [];
  });
  // Every key this page rendered a control for, so the server can keep the ones it did not.
  return {panels: panels, hidden: hidden,
          declared: Object.keys(panels).reduce(function(acc, k){
            acc[k] = panels[k].concat(hidden[k] || []); return acc; }, {})};
}

window.movePanel = function(dir, btn){
  var panel = btn.closest('[data-panel]');
  var region = panel && panel.closest('[data-region]');
  if (!region) return;
  var sibs = Array.prototype.slice.call(region.querySelectorAll(':scope > [data-panel]'));
  var at = sibs.indexOf(panel), to = at + (dir < 0 ? -1 : 1);
  if (at < 0 || to < 0 || to >= sibs.length) return;
  if (dir < 0) region.insertBefore(panel, sibs[to]);
  else region.insertBefore(sibs[to], panel);
  var keep = panel.querySelector('.panel-tools button:not([disabled])');
  if (keep) keep.focus();
  saveHostOrder();
};

// Hiding removes the node and drops a restore chip, so the next server render agrees with what the
// user is looking at right now (the server skips hidden panels entirely).
window.hidePanel = function(btn){
  var panel = btn.closest('[data-panel]');
  var region = panel && panel.closest('[data-region]');
  if (!region) return;
  var key = panel.getAttribute('data-panel');
  // The tile's English label (data-label), not its text: that is already translated, and a chip
  // written in one language stays in it — setLang() restores each node to the text it first saw,
  // which for the chip was the translation, so it never followed a live language switch.
  var label = panel.getAttribute('data-label')
    || (panel.querySelector('.text-secondary.small') || {}).textContent || key;
  var bar = document.getElementById(region.id + '-hidden');
  if (!bar){
    bar = document.createElement('div');
    bar.id = region.id + '-hidden';
    bar.className = 'mb-4 d-flex align-items-center gap-2 flex-wrap';
    var lead = document.createElement('span');
    lead.className = 'text-secondary small';
    lead.textContent = 'Hidden:';
    bar.appendChild(lead);
    region.parentNode.insertBefore(bar, region.nextSibling);
  }
  var chip = document.createElement('button');
  chip.type = 'button';
  chip.className = 'btn btn-sm btn-outline-secondary';
  chip.setAttribute('data-action', 'showPanel');
  chip.setAttribute('data-args', JSON.stringify([region.getAttribute('data-region'), key, '@self']));
  chip.title = 'Show this panel again';
  chip.textContent = label.trim();
  bar.appendChild(chip);
  panel.remove();
  saveHostOrder();
};

// Restoring needs the panel's markup back, which only the server has — so save first, then reload
// once the save is acknowledged. Reloading before it lands would resurrect the old layout.
window.showPanel = function(region, key, btn){
  // Declare the key before saving, or the server puts it straight back in `hidden`. collectPanels
  // builds the payload FROM THE DOM: once the restore chip is removed the key is in neither
  // `panels` nor `hidden`, so it is not in `declared` either — and the endpoint's merge rule is to
  // keep every stored key the page did not declare, precisely so one page cannot erase another
  // page's layout. So the unhide saved a payload that read as "this page knows nothing about
  // 'offline'", the server kept it hidden, and the reload rendered it hidden again. Verified by
  // feeding the real payload through the real merge: the key comes back in `hidden` every time.
  // A placeholder node is enough — the reload replaces the region wholesale.
  var reg = document.querySelector('[data-region="' + region + '"]');
  if (reg){
    var ph = document.createElement('div');
    ph.setAttribute('data-panel', key);
    reg.appendChild(ph);
  }
  btn.remove();
  saveHostOrder(function(){ location.reload(); });
};

function collectLayout(){
  var host_order = [], server_order = {};
  hostCards().forEach(function(card){
    var rid = Number.parseInt(card.getAttribute('data-remote-id'), 10);
    if (Number.isNaN(rid)) return;
    host_order.push(rid);
    server_order[rid] = Array.prototype.slice
      .call(card.querySelectorAll('tbody tr[data-server-id]'))
      .map(function(tr){ return Number.parseInt(tr.getAttribute('data-server-id'), 10); })
      .filter(function(n){ return !Number.isNaN(n); });
  });
  var p = collectPanels();
  return {host_order: host_order, server_order: server_order,
          panels: p.panels, hidden: p.hidden, declared: p.declared};
}

// `then` runs only after the server has ACKNOWLEDGED the save — showPanel needs that, because it
// reloads to get the restored panel's markup and a reload before the save lands would undo it.
function saveHostOrder(then){
  clearTimeout(_orderSaveTimer);                 // one request per burst of clicks, not per click
  _orderSaveTimer = setTimeout(function(){
    fetch(MOUNT + '/api/account/ui-order', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},   // the wrapper adds CSRF, not this
      body: JSON.stringify(collectLayout())
    })
      // r.ok first: an expired session answers 302 -> HTML login page and a CSRF failure answers
      // an HTML 400, either of which would explode inside r.json() and look like success.
      .then(function(r){ if(!r.ok) throw 0; return r.json(); })
      .then(function(d){ if(!d || d.success === false) throw 0; if (then) then(); })
      .catch(function(){
        if (window.toast) toast('Could not save your layout — it will revert on reload.', 'danger');
      });
  }, 400);
}

// Move one host card up (dir<0) or down (dir>0). MOVES the existing node rather than rebuilding:
// the cells carry ids the pollers address (status-<id>, res-<id>) and the delegated handlers walk
// up with closest(), both of which survive a move and neither of which survives a re-render.
window.moveHostCard = function(dir, btn){
  var card = btn.closest('.server-remote-card');
  var wrap = document.getElementById('server-cards');
  if (!card || !wrap) return;
  var cards = hostCards(), at = cards.indexOf(card), to = at + (dir < 0 ? -1 : 1);
  if (at < 0 || to < 0 || to >= cards.length) return;         // already at the end: no-op
  if (dir < 0) wrap.insertBefore(card, cards[to]);
  else wrap.insertBefore(cards[to], card);
  // Keep keyboard focus travelling with the card, so repeated arrow presses keep working. Guarded:
  // if a later change disables the end buttons, this must not throw mid-reorder.
  var keep = card.querySelector('.host-move button:not([disabled])');
  if (keep) keep.focus();
  saveHostOrder();
};

// Move one server row within its own host card. Rows hidden by the search filter are SKIPPED, so a
// move always lands where the user can see it — swapping with an invisible neighbour looks like the
// button did nothing.
// Keep each install-progress row directly under the server it describes.
//
// install_progress.js inserts `tr[data-progress-for=<id>]` immediately after that server's row and
// never moves it again — dashRow() finds an existing one by that attribute and only refills it. So
// every path that REORDERS server rows has to carry the progress row with them. Sorting a column
// already did this inline; the arrow buttons and the drag handle did not, and left the bar sitting
// under whichever server happened to end up above it.
function reattachProgressRows(tb){
  if (!tb) return;
  Array.prototype.forEach.call(tb.querySelectorAll('tr[data-server-id]'), function(r){
    var prog = tb.querySelector('tr[data-progress-for="' + r.getAttribute('data-server-id') + '"]');
    // insertBefore(x, r.nextSibling) puts it straight after r, and moves it if it is elsewhere.
    if (prog && r.nextSibling !== prog) tb.insertBefore(prog, r.nextSibling);
  });
}
window.reattachProgressRows = reattachProgressRows;

window.moveServerRow = function(dir, btn){
  var row = btn.closest('tr[data-server-id]');
  if (!row) return;
  var body = row.parentNode;
  var rows = Array.prototype.slice.call(body.querySelectorAll('tr[data-server-id]'))
                  .filter(function(tr){ return tr === row || tr.style.display !== 'none'; });
  var at = rows.indexOf(row), to = at + (dir < 0 ? -1 : 1);
  if (at < 0 || to < 0 || to >= rows.length) return;      // already first/last visible: no-op
  if (dir < 0) body.insertBefore(row, rows[to]);
  else body.insertBefore(rows[to], row);
  reattachProgressRows(body);
  var keep = row.querySelector('.srv-move button:not([disabled])');
  if (keep) keep.focus();
  saveHostOrder();
};

function copyAddr(addr) {
  window.copyText(addr, 'Copied');
}

// Inline server actions (no page reload).
// Restart and Stop disconnect whoever is playing, so they ask first. The server DETAIL page has
// always confirmed them; the dashboard did not — and an inconsistency that points this way is the
// dangerous one, because the dashboard is where you click fastest and the rows sit next to each
// other. Stop had no confirmation here at all, which was worse than the reported Restart.
//
// No extra request: the row already carries data-name, and refreshStatus keeps data-players
// current (-1 when the count is unknown), so the warning can say who is online from the DOM.
function _actionRow(id) {
  var row = document.querySelector('tr[data-server-id="' + id + '"]');
  var n = row ? Number.parseInt(row.getAttribute('data-players'), 10) : Number.NaN;
  return {
    name: (row && row.getAttribute('data-name')) || tf('server #{id}', {id: id}),
    players: (Number.isFinite(n) && n >= 0) ? n : null      // null = not known, so do not claim either way
  };
}
function _playerNote(n) {
  if (n === null) return '';                          // unknown: say nothing rather than guess
  if (!n) return ' ' + t('Nobody is connected right now.');
  return ' ' + (n === 1 ? t('1 player connected right now — they will be disconnected.')
                        : tf('{n} players connected right now — they will be disconnected.', {n: n}));
}
function doAction(id, action, btn) {
  if (action === 'restart' || action === 'stop') {
    var info = _actionRow(id);
    confirmDialog({
      // Whole sentences per action (translated, then the name goes in): titleCase(action) + ' server'
      // was one node no catalog key matched.
      title: action === 'stop' ? 'Stop server' : 'Restart server',
      icon: action === 'stop' ? 'stop-fill' : 'arrow-repeat',
      confirmClass: action === 'stop' ? 'btn-danger' : 'btn-warning',
      confirmLabel: titleCase(action),
      // bodyText, not body: it is set with textContent, so a server named with an apostrophe or a
      // stray < is shown literally and cannot reach the markup.
      bodyText: tf(action === 'stop' ? 'Stop "{name}"?' : 'Restart "{name}"?', {name: info.name}) + _playerNote(info.players),
      onConfirm: function () { _runAction(id, action, btn); }
    });
    return;
  }
  _runAction(id, action, btn);   // start is not destructive — no prompt
}
// A start refused because its port is in use (panel/services/port_check.py): the reason, and a
// "Start anyway" that sends the same action again with force, which skips the check.
function _offerStartAnyway(id, action, btn, message) {
  confirmDialog({ title: t('Port in use'), icon: 'exclamation-triangle', bodyText: message,
                  confirmLabel: t('Start anyway'), confirmClass: 'btn-warning',
                  onConfirm: function () { _runAction(id, action, btn, true); } });
}
function _runAction(id, action, btn, force) {
  var original = btn.innerHTML;
  btn.disabled = true; btn.innerHTML = '<span class="spinner-border spinner-border-sm"></span>';
  fetch(MOUNT + '/api/server/' + id + '/action', {  // nosemgrep
    method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(force ? { action: action, force: true } : { action: action })
  })
  .then(r => r.json())
  .then(d => {
    if (d.port_in_use && !force) { _offerStartAnyway(id, action, btn, d.message); return; }
    toast(d.message || (d.success ? tf('Server {action} issued', {action: action}) : 'Action failed'), d.success ? 'success' : 'danger');
    setTimeout(refreshStatus, 1500);
  })
  .catch(() => toast('Action failed', 'danger'))
  .finally(() => { btn.disabled = false; btn.innerHTML = original; })  // nosemgrep
  .catch(() => { /* failure already reported above; this only stops a throwing cleanup going unhandled */ });
}

// ── Bulk actions ──────────────────────────────────────────────
// Run one action across every checked server in a single request. The server
// dispatches each in the background, so this returns immediately and the live
// status poll below reflects the outcome per row.
function selectedChecks() {
  return Array.prototype.slice.call(document.querySelectorAll('.srv-check:checked'));
}
function selectedIds() {
  return selectedChecks().map(function (c) { return c.value; });
}
// The selection as of the last updateBulkBar(), by server id — what restoreBulkSelection() puts back
// after the card region is re-rendered underneath it.
var _bulkSelected = {};
function restoreBulkSelection() {
  document.querySelectorAll('.srv-check').forEach(function (c) {
    if (_bulkSelected[c.value]) c.checked = true;
  });
  updateBulkBar();   // re-counts from the boxes: a server that is gone drops out of the count
}
function updateBulkBar() {
  var checks = selectedChecks(), n = checks.length;
  _bulkSelected = {};
  checks.forEach(function (c) { _bulkSelected[c.value] = true; });
  document.querySelectorAll('.bulk-count').forEach(function (el) { el.textContent = n; });
  document.querySelectorAll('.bulk-bar').forEach(function (bar) { bar.style.display = n ? '' : 'none'; });
  // Hide the Update button when NONE of the selected servers support updating (e.g. a lone cod
  // server, which has no LinuxGSM update command) — no point offering an action that can't run.
  var anyUpdatable = checks.some(function (c) { return c.getAttribute('data-supports-update') !== 'false'; });
  document.querySelectorAll('.bulk-update-btn').forEach(function (b) { b.style.display = anyUpdatable ? '' : 'none'; });
}
function toggleAll(cb) {
  var card = cb.closest('.server-remote-card');
  if (!card) return;
  card.querySelectorAll('.srv-check').forEach(function (c) {
    if (c.closest('tr').style.display !== 'none') c.checked = cb.checked;   // visible rows only
  });
  updateBulkBar();
}
function clearSelection() {
  document.querySelectorAll('.srv-check, .srv-check-all').forEach(function (c) { c.checked = false; });
  updateBulkBar();
}
function bulkAction(action) {
  var checks = selectedChecks();
  var ids = checks.map(function (c) { return Number(c.value); });
  if (!ids.length) { toast('Select at least one server first.', 'warning'); updateBulkBar(); return; }
  var skippedNoUpdate = 0;
  if (action === 'update') {
    // Mixed selection: only update servers whose game has a LinuxGSM update command; skip the
    // rest instead of failing them. The server enforces this too (defence in depth).
    var updatable = checks.filter(function (c) { return c.getAttribute('data-supports-update') !== 'false'; });
    skippedNoUpdate = ids.length - updatable.length;
    ids = updatable.map(function (c) { return Number(c.value); });
    if (!ids.length) { toast('None of the selected servers support updating.', 'warning'); return; }
  }
  var run = function () {
    var btns = document.querySelectorAll('.bulk-bar button');
    btns.forEach(function (b) { b.disabled = true; });
    fetch(MOUNT + '/api/servers/bulk-action', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: action, server_ids: ids })
    })
      .then(r => r.json())
      .then(d => {
        var nq = (d.queued || []).length, skip = (d.skipped || []).length + skippedNoUpdate;
        var extra = skip ? ' ' + tf('({n} skipped)', {n: skip}) : '';
        if (nq) toast(tf(nq === 1 ? '{action} started on 1 server' : '{action} started on {n} servers',
                         {action: t(titleCase(action)), n: nq}) + extra, 'success');
        else toast((d.message || 'Nothing to do') + extra, 'warning');
        clearSelection();
        setTimeout(refreshStatus, 1500);
      })
      .catch(() => toast('Bulk action failed', 'danger'))
      .finally(() => { btns.forEach(function (b) { b.disabled = false; }); })
      .catch(() => { /* failure already reported above; this only stops a throwing cleanup going unhandled */ });
  };
  // Restart joined stop and update here: it disconnects every player on every selected server, so
  // the one action that skipped the prompt was also the easiest to fire by accident.
  if (action === 'stop' || action === 'update' || action === 'restart') {
    var note = _bulkPlayersNote(action, checks);
    confirmDialog({
      title: tf(ids.length === 1 ? '{action} 1 server' : '{action} {n} servers', {action: t(titleCase(action)), n: ids.length}),
      icon: 'exclamation-triangle',
      confirmClass: action === 'stop' ? 'btn-danger' : 'btn-warning',
      confirmLabel: titleCase(action),
      bodyText: tf(ids.length === 1 ? 'Run "{action}" on 1 server?' : 'Run "{action}" on {n} servers?', {action: action, n: ids.length}) + note,
      onConfirm: run
    });
  } else {
    run();
  }
}
// The confirm's "N players connected across them will be disconnected." ('' when no row knows a
// count, when none is connected, or for an update). Total players across the selection, from the
// same live row attribute the per-row confirm uses. Summed only over rows that actually know their
// count.
function _bulkPlayersNote(action, checks) {
  var known = checks.map(function (c) {
    var row = c.closest('tr');
    var n = row ? Number.parseInt(row.getAttribute('data-players'), 10) : Number.NaN;
    return (Number.isFinite(n) && n >= 0) ? n : null;
  }).filter(function (n) { return n !== null; });
  var online = known.reduce(function (a, n) { return a + n; }, 0);
  return (action === 'update' || !known.length || !online) ? ''
    : ' ' + (online === 1 ? t('1 player connected across them will be disconnected.')
                          : tf('{n} players connected across them will be disconnected.', {n: online}));
}

// Keep the bar's count in sync as individual boxes are toggled.
document.addEventListener('change', function (e) {
  if (e.target && e.target.classList && e.target.classList.contains('srv-check')) updateBulkBar();
});

// Each tag chip's colour, from data-tag-color: the page policy refuses a style attribute, and a
// property set through the CSSOM is allowed (server_tags.js paints a repainted chip the same way).
// Setting it also writes the style attribute, which panel.css's .tag-chip[style*="background-color"]
// reads for the dark text a coloured chip needs.
// Run on load and after every refresh of the server cards (afterDashRefresh).
function paintTagChips() {
  document.querySelectorAll('.tag-chip[data-tag-color]').forEach(function (c) {
    c.style.backgroundColor = c.getAttribute('data-tag-color');
  });
}
paintTagChips();

// makeSortable lives in base.html, whose footer script runs after this block is parsed — so wait.
if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', bindDragRegions);
else bindDragRegions();

// Minimal toast helper.
// Uses the global window.toast (base.html) — one implementation, consistent independent timing.
