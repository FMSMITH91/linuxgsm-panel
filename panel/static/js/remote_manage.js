// tab switching and the Security tab (fail2ban, events, logs)
// Split out of one 86KB file; these load in order and behave as one script.
// Reboot-required banner for THIS remote (the panel host is shown globally by base.html, so skip it
// here to avoid a duplicate).
if (!IS_LOCAL && window.rebootNagCheck) { window.rebootNagCheck(REMOTE_ID, REMOTE_NAME); }

// ── Section tabs: show only the cards for the selected group (Overview / Host Controls /
// Maintenance). Cards keep their place/markup/JS; we just toggle visibility. The sidebar's
// ── Security tab: fail2ban bans (panel + ssh), recent events, raw logs ──────────
// Panel host hits /api/panel/security/*; a remote hits /api/remote/<id>/security/* (over SSH).
function secBase(){ return IS_LOCAL ? MOUNT+'/api/panel/security' : MOUNT+'/api/remote/'+REMOTE_ID+'/security'; }
// Every change on the security cards (block, auto-block, whitelist, unban) is a step_up_required route:
// a sign-in past the confirmation window confirms the password in a dialog first (step_up_form.js's
// window.stepUpThen); without it the server's 403 still sends the tab to the confirm page and back.
function _secStepUp(go){ if(window.stepUpThen) window.stepUpThen(go, window.STEP_UP_TOTP === true); else go(); }
// True once the Auto-block toggle shows the host's REAL state. The toggle is rendered unchecked and
// repainted only when /top-ips answers, which comes after several SSH reads (25 s and more on a
// slow host) — and saveThreshold posts the toggle's state back as `enabled`. Saving before that
// answer switched auto-block OFF for the host while the toast said it was blocking at N+.
var _autoblockKnown = false;
// This tab's reads, as JSON or a rejection that says WHY there is none. Each card's .catch showed one
// line, "Could not load top offenders.", for every way a request can fail before its answer is
// read: the connection dropping (the panel restarting under an update, a proxy giving up on a slow
// read), an error page from the panel or the proxy in front of it, a sign-in page. The route itself
// answers JSON for every host state (an unreadable or slow log, a failed read), so this line was
// the only thing on the card when something else was wrong, and it named nothing. uidWhy: "net"
// (no answer), "http" (an error status; uidStatus has it) or "page" (200, but not JSON).
function _uidReadJson(url){
  function fail(why, status){ var e = new Error('not a reading'); e.uidWhy = why; e.uidStatus = status; return e; }
  return fetch(url).then(function(r){
    if (r.ok === false) throw fail('http', r.status);
    return r.json().catch(function(){ throw fail('page', r.status); });
  }, function(){ throw fail('net', 0); });
}
// The card's message for a read that failed: what failed, then why. Fixed English in their own
// <span>s, which the page's translator renders (and renders again on a language switch); the one
// with a value in it translated whole, the status a number.
var _UID_WHY = {
  net: 'The panel did not answer: the connection dropped, or the panel was restarting. Try again in a moment.',
  page: 'The answer was a web page, not a reading: reload this page (you may need to sign in again).'
};
function _uidFailHtml(what, err){
  var why = err && err.uidWhy;
  var reason = why === 'http'
    ? tfHtml('The panel answered with an error (HTTP {status}) instead of a reading. Try again; if it repeats, the panel\'s log has the cause.', {status: String(Number(err.uidStatus) || 0)})
    : (_UID_WHY[why] ? '<span>'+escapeHtml(_UID_WHY[why])+'</span>' : '');
  return '<div class="small text-danger"><span>'+escapeHtml(what)+'</span>'+(reason ? ' '+reason : '')+'</div>';  // nosemgrep - fixed strings, escaped; the status is a number
}
// A long table on this tab shows its first `n` rows; the rest are drawn hidden, behind one "Show all"
// under it (uidShowAll). Top offenders lists up to 100 addresses and the events card every recent
// failure, which made the tab several screens long before Raw logs. Nothing is fetched again.
function _uidCapped(rowsHtml, n){
  if (rowsHtml.length <= n) return {rows: rowsHtml.join(''), more: ''};
  return {rows: rowsHtml.map(function(r, i){ return i < n ? r : r.replace('<tr', '<tr hidden'); }).join(''),
          more: '<button type="button" class="btn btn-link btn-sm p-0 mt-1"'+_da('uidShowAll',['@self'])+'>'
                +tfHtml('Show all {n}', {n: String(rowsHtml.length)})+'</button>'};
}
function uidShowAll(btn){
  var box = btn && btn.parentElement; if(!box) return;
  box.querySelectorAll('tr[hidden]').forEach(function(r){ r.hidden = false; });
  btn.remove();
}
function loadSecurity(){ loadSecurityBans(); loadSecurityTopIps(); loadSecurityEvents(); }
function loadSecurityTopIps(){
  var el=document.getElementById('sec-top'); if(!el) return;
  // The card's controls - Auto-block, the threshold, the whitelist - from one /top-ips answer.
  function paintControls(d){
    // Only repaint a control from a value the payload ACTUALLY CARRIED. This was
    // `tog.checked = !!(d && d.autoblock)`, and the error payload has no `autoblock` key — so a
    // failed read showed the Auto-block toggle OFF. saveThreshold then reads that toggle back
    // ("preserve the on/off state"), which turned one failed read plus one Save into
    // auto-blocking being persistently disabled on a host that had it on.
    var tog=document.getElementById('sec-autoblock');
    if(tog && d && 'autoblock' in d){ tog.checked=!!d.autoblock; _autoblockKnown=true; }
    var th=document.getElementById('sec-threshold');
    if(th && d && d.threshold!=null) th.value=d.threshold;
    if(d && 'whitelist' in d) renderWhitelist(d.whitelist||[]);
  }
  _uidReadJson(secBase()+'/top-ips').then(function(d){
    paintControls(d);
    var ips=(d&&d.ips)||[];
    // "nothing to report" and "the panel could not read the log" are different answers, and the
    // second one must not read as a clean bill of health on a SECURITY card.
    if(d && (d.error || d.unreadable)){
      el.innerHTML='<div class="small text-danger">'
        +'Could not read this fail2ban log, so recent offenders are unknown.'
        +'</div>';  // nosemgrep - fixed string, no interpolation
      return;
    }
    if(!ips.length){ el.innerHTML='<div class="small text-secondary">No fail2ban activity logged yet.</div>'; return; }
    var rows=ips.map(function(o,i){
      // Number() at the sink: the counts go into innerHTML unescaped, and the server's int() parse
      // (after _F2B_EVENT_RE) should not be the only thing keeping markup out of the page.
      var att = Number(o.attempts) || 0, bans = Number(o.bans) || 0;
      var badge = o.banned_now ? '<span class="badge bg-danger">banned now</span>'
                : (bans>0 ? '<span class="badge bg-secondary fw-normal">'+bans+' <span>'+(bans===1?'ban':'bans')+'</span></span>' : '');
      var block = o.blocked
        ? '<span class="badge bg-dark border me-1 fw-normal"><i class="bi bi-shield-fill-x"></i> blocked</span>'
          +'<button class="btn btn-link btn-sm p-0 fs-r72"'+_da('unblockOffender',[o.ip,'@self'])+'>unblock</button>'
        : '<button class="btn btn-sm btn-outline-danger py-0 px-1 fs-r72"'+_da('blockOffender',[o.ip,'@self'])+'><i class="bi bi-shield-lock"></i> Block</button>';
      // Which fail2ban jail(s) caught this IP (e.g. sshd, recidive, the panel-login jail).
      var jails=(o.jails||[]);
      var jailCell = jails.length
        ? jails.map(function(j){ return '<span class="badge border text-secondary me-1 mb-1 fw-normal">'+escapeHtml(j)+'</span>'; }).join('')
        : '<span class="text-secondary">—</span>';
      return '<tr><td class="small text-secondary">'+(i+1)+'</td>'
        +'<td class="small"><code>'+escapeHtml(o.ip)+'</code></td>'
        +'<td class="small text-end">'+att+'</td>'
        +'<td class="small text-end">'+bans+'</td>'
        +'<td class="small text-nowrap">'+jailCell+'</td>'
        +'<td class="small">'+badge+'</td>'
        +'<td class="small text-nowrap">'+block+'</td></tr>';
    });
    var cap=_uidCapped(rows, 10);
    el.innerHTML='<div class="table-responsive"><table class="table table-sm align-middle mb-0">'  // nosemgrep
      +'<thead><tr><th class="small">#</th><th class="small">IP</th><th class="small text-end">Attempts</th>'
      +'<th class="small text-end">Bans</th><th class="small">Jail</th><th class="small">Status</th><th class="small">Firewall</th></tr></thead>'
      +'<tbody>'+cap.rows+'</tbody></table></div>'+cap.more;
  }).catch(function(err){ el.innerHTML=_uidFailHtml('Could not load top offenders.', err); });  // nosemgrep - _uidFailHtml escapes
}
function blockOffender(ip, btn){
  confirmDialog({title:'Block IP', icon:'shield-lock', confirmClass:'btn-danger', confirmLabel:'Block (all ports)',
    bodyText:tf('Firewall-block {ip} on ALL ports (UFW)? It won\'t be able to reach SSH, the panel, or any game server on this host until you unblock it.', {ip: ip}),
    onConfirm:function(){ _secStepUp(function(){
      if(btn) btn.disabled=true;
      fetch(secBase()+'/block',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ip:ip})})
        .then(function(r){return r.json();}).then(function(d){ if(window.toast) toast(d.message||(d.success?'Blocked':'Failed'), d.success?'success':'danger'); _uitKeptOutChanged(); })
        .catch(function(){ if(window.toast) toast('Block failed','danger'); if(btn) btn.disabled=false; });
    }); }});
}
// A block or unblock from Top offenders changes the Blocked IPs list on the same tab as well:
// both are repainted (the list from a fresh firewall read, remote_firewall.js).
function _uitKeptOutChanged(){
  loadSecurityTopIps();
  if (window.refreshFirewall) refreshFirewall();
}
function unblockOffender(ip, btn){ _secStepUp(function(){ _unblockOffenderNow(ip, btn); }); }
function _unblockOffenderNow(ip, btn){
  if(btn) btn.disabled=true;
  fetch(secBase()+'/block',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ip:ip,unblock:true})})
    .then(function(r){return r.json();}).then(function(d){ if(window.toast) toast(d.message||(d.success?'Unblocked':'Failed'), d.success?'success':'info'); _uitKeptOutChanged(); })
    .catch(function(){ if(window.toast) toast('Unblock failed','danger'); if(btn) btn.disabled=false; });
}
// The click has already flipped the switch: put it back to the host's state until the change is
// confirmed and sent. A cancelled password dialog then leaves it showing the truth, and the
// threshold Save (which posts the switch's state with the threshold) cannot send an unconfirmed one.
function toggleAutoblock(cb){
  if(!cb) return;
  var want=!!cb.checked;
  cb.checked=!want;
  _secStepUp(function(){ cb.checked=want; _toggleAutoblockNow(cb); });
}
function _toggleAutoblockNow(cb){
  var on=!!(cb&&cb.checked);
  fetch(secBase()+'/autoblock',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({enabled:on})})
    .then(function(r){return r.json();}).then(function(d){
      // A refusal is JSON too ({"success": false} from a denial, or "No local host record."): it
      // was toasted as done, with the switch left where the click put it.
      if(!d || !d.success){
        if(window.toast) toast((d && d.message) || 'Couldn\'t change auto-block','danger');
        if(cb) cb.checked=!on;
        return;
      }
      if(window.toast) toast(on?'Auto-block on — applying now…':'Auto-block off', on?'success':'info');
      setTimeout(loadSecurityTopIps, on?2500:300);   // give the immediate reconcile a moment
    }).catch(function(){ if(window.toast) toast('Couldn\'t change auto-block','danger'); if(cb) cb.checked=!on; });
}
// The endpoint clamps to 100000 and answers the clamped value, which thresholdSaveToast below
// reads as "a non-superadmin was ignored": a superadmin who typed 150000 was told the threshold
// had not changed and that only a superadmin could change it. Refused here, as below 1 is.
function _r15aThresholdOk(v){ return !!v && v>=1 && v<=100000; }
function saveThreshold(btn){ _secStepUp(function(){ _saveThresholdNow(btn); }); }
function _saveThresholdNow(btn){
  var inp=document.getElementById('sec-threshold'); var v=Number.parseInt(inp&&inp.value,10);
  if(!_r15aThresholdOk(v)){ if(window.toast) toast('Enter a number of attempts from 1 to 100000','info'); return; }
  // The on/off state rides along (the endpoint sets both), so it has to be the host's real one:
  // an unpainted toggle reads OFF whatever the host has. Refuse until it has been read.
  if(!_autoblockKnown){ if(window.toast) toast('The auto-block settings are still loading. Save again once they show.','info'); return; }
  var on=!!(document.getElementById('sec-autoblock')||{}).checked;   // preserve the on/off state
  if(btn) btn.disabled=true;
  fetch(secBase()+'/autoblock',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({enabled:on,threshold:v})})
    .then(function(r){return r.json();}).then(function(d){
      if(btn) btn.disabled=false;
      if(window.toast) toast.apply(null, thresholdSaveToast(d, v));
      setTimeout(loadSecurityTopIps, on?2500:300);
    }).catch(function(){ if(btn) btn.disabled=false; if(window.toast) toast('Couldn\'t save the threshold','danger'); });
}
// [message, level] for what the endpoint ACTUALLY did. It answered "Threshold saved" whatever
// happened: the threshold is install-wide, so for anyone but a superadmin the endpoint ignores it
// and still succeeds — and the saved state includes auto-block being on or off for this host.
function thresholdSaveToast(d, asked){
  if(!d || !d.success) return [(d && d.message) || 'Couldn\'t save the threshold', 'danger'];
  var t = Number(d.threshold);
  // window.tf: `t` is the threshold in here.
  if(t !== asked) return [window.tf('Threshold unchanged at {n}+ attempts / 7 days — it applies to every host, so only a superadmin can change it.', {n: t}), 'warning'];
  if(!d.enabled) return [window.tf('Threshold saved at {n}+ attempts / 7 days — auto-block is off for this host.', {n: t}), 'info'];
  return [window.tf('Threshold saved — auto-blocking IPs with {n}+ attempts / 7 days.', {n: t}), 'success'];
}
function renderWhitelist(list){
  var el=document.getElementById('sec-wl-list'); if(!el) return;
  if(!list.length){ el.innerHTML='<span class="small text-secondary">Nothing whitelisted. Your Tailscale IPs are always exempt.</span>'; return; }
  el.innerHTML=list.map(function(ip){  // nosemgrep
    return '<span class="badge bg-secondary d-inline-flex align-items-center gap-1 fw-normal">'
      +'<code class="text-reset">'+escapeHtml(ip)+'</code>'
      +'<button type="button" class="btn btn-link p-0 text-light fs-r70 lh-1 text-decoration-none" '
      +_da('removeWhitelist',[ip])+' title="Remove from whitelist">&times;</button></span>';
  }).join('');
}
function addWhitelist(btn){ _secStepUp(function(){ _addWhitelistNow(btn); }); }
function _addWhitelistNow(btn){
  var inp=document.getElementById('sec-wl-input'); var ip=((inp&&inp.value)||'').trim();
  if(!ip){ if(window.toast) toast('Enter an IP or CIDR first','info'); return; }
  if(btn) btn.disabled=true;
  fetch(secBase()+'/whitelist',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ip:ip})})
    .then(function(r){return r.json();}).then(function(d){
      if(btn) btn.disabled=false;
      if(d.success){ if(inp) inp.value=''; renderWhitelist(d.whitelist||[]);
        if(window.toast) toast(tf('{ip} whitelisted — it won\'t be banned or blocked.', {ip: d.added}), 'success'); loadSecurityTopIps(); }
      else if(window.toast){ toast(d.message||'Could not add it','danger'); }
    }).catch(function(){ if(btn) btn.disabled=false; if(window.toast) toast('Could not add it','danger'); });
}
function removeWhitelist(ip){ _secStepUp(function(){ _removeWhitelistNow(ip); }); }
function _removeWhitelistNow(ip){
  fetch(secBase()+'/whitelist',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ip:ip,remove:true})})
    .then(function(r){return r.json();}).then(function(d){
      // A refusal (403 for anyone but a superadmin) has no whitelist in it: rendering `[]` painted
      // "Nothing whitelisted" and the toast said removed, while the address stayed exempt from
      // every ban and auto-block on every host.
      if(!d || !d.success){ _r30aWhitelistRemoveRefused(d); return; }
      if('whitelist' in d) renderWhitelist(d.whitelist||[]);
      if(window.toast) toast(tf('{ip} removed from the whitelist', {ip: d.removed||ip}),'info');
    }).catch(function(){ if(window.toast) toast('Could not remove it','danger'); });
}
// A removal the panel refused. An entry no longer on the list (another tab took it off) is
// refused WITH the list as it is now, so the page stops showing it; a refusal without one (a 403)
// leaves the list as drawn.
function _r30aWhitelistRemoveRefused(d){
  if(d && d.whitelist) renderWhitelist(d.whitelist);
  if(window.toast) toast((d && d.message)||'Could not remove it','danger');
}
function loadSecurityBans(){
  var el=document.getElementById('sec-bans'); if(!el) return;
  _uidReadJson(secBase()+'/bans').then(function(d){
    // "could not read" comes FIRST, because both answers below are reassuring and only one of
    // them is a fact. An unreadable host, or one where fail2ban is installed but stopped, used to
    // render as "No fail2ban jails found." — the same thing a healthy host with nothing configured
    // shows.
    // `d.error` belongs in the same branch: both /bans routes answer a raised read with
    // 200 {installed:false, jails:[], error:"…"}. installed:false there is the route's FALLBACK
    // SHAPE, not a measurement, so a host whose SSH session was refused was told, on the page
    // whose job is to say whether it is protected, that it has no brute-force protection
    // installed. The response was already carrying the word that made it honest.
    if(d && (d.unreadable || d.error)){
      el.innerHTML='<div class="small text-danger">'
        +'Could not read fail2ban on this host, so its jails are unknown.'
        +'</div>';  // nosemgrep - fixed string, no interpolation
      return;
    }
    if(!d.installed){ el.innerHTML='<div class="small text-secondary">fail2ban isn\'t installed on this host.</div>'; return; }
    if(!d.jails||!d.jails.length){ el.innerHTML='<div class="small text-secondary">No fail2ban jails found.</div>'; return; }
    el.innerHTML=d.jails.map(function(j){  // nosemgrep
      var head='<div class="small mb-1"><strong data-no-i18n>'+escapeHtml(j.jail)+'</strong> '
        // Counts apart from their words (and made numbers here, at the innerHTML sink), so each
        // word is a whole node the i18n walker can translate.
        +'<span class="badge bg-'+(j.currently_banned?'danger':'secondary')+'">'+(Number(j.currently_banned)||0)+' <span>banned</span></span> '
        +'<span class="text-secondary fs-r70">'+(Number(j.total_banned)||0)+' <span>total</span> · '
        +(Number(j.total_failed)||0)+' <span>failed</span></span> '
        +'<button class="btn btn-link p-0 ms-1 fs-r70 align-baseline"'
        +_da('loadSecurityLog',['fail2ban',j.jail])+' title="Show this jail\'s ban/unban activity">view log</button></div>';
      var body=(j.banned_ips&&j.banned_ips.length)
        ? '<div class="d-flex flex-wrap gap-2">'+j.banned_ips.map(function(ip){
            return '<span class="badge border bg-dark fw-normal">'+escapeHtml(ip)
              +' <button class="btn btn-link p-0 ms-1 text-danger fs-r70 align-baseline"'
              +_da('unbanIp',[j.jail,ip,'@self'])+' title="Lift this ban">unban</button></span>'; }).join('')+'</div>'
        : '<div class="text-secondary small">No IPs banned right now.</div>';
      return '<div class="mb-3">'+head+body+'</div>';
    }).join('');
  }).catch(function(err){ el.innerHTML=_uidFailHtml('Could not load bans.', err); });  // nosemgrep - _uidFailHtml escapes
}
function unbanIp(jail, ip, btn){ _secStepUp(function(){ _unbanIpNow(jail, ip, btn); }); }
function _unbanIpNow(jail, ip, btn){
  if(btn) btn.disabled=true;
  fetch(secBase()+'/unban',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({jail:jail,ip:ip})})
    .then(function(r){return r.json();}).then(function(d){
      if(window.toast) toast(d.message||(d.success?'Unbanned':'Failed'), d.success?'success':'danger');
      loadSecurityBans();
    }).catch(function(){ if(window.toast) toast('Unban request failed','danger'); if(btn) btn.disabled=false; });
}
function loadSecurityEvents(){
  var el=document.getElementById('sec-events'); if(!el) return;
  _uidReadJson(MOUNT+'/api/panel/security/events').then(function(d){
    // The route answers a failed audit-log read 200 {events: [], error} — "could not read" first,
    // as the bans/top-ips/log readers on this tab do, not "No security events yet."
    if(!d || d.error || !Array.isArray(d.events)) throw new Error('not a reading');
    var ev=d.events;
    if(!ev.length){ el.innerHTML='<div class="small text-secondary">No security events yet.</div>'; return; }
    var rows=ev.map(function(e){
      var t=e.time?new Date(e.time).toLocaleString():'';
      var cls=e.action==='fail2ban_ban'?'text-danger':((e.action==='login_blocked'||e.action==='api_token_blocked')?'text-warning':'text-secondary');
      return '<tr><td class="small text-secondary text-nowrap">'+escapeHtml(t)+'</td>'
        +'<td class="small"><code class="'+cls+'">'+escapeHtml(e.action)+'</code></td>'
        +'<td class="small" data-no-i18n>'+escapeHtml(e.user||'')+'</td>'
        +'<td class="small text-secondary">'+escapeHtml(e.detail||'')+'</td>'
        +'<td class="small text-secondary">'+escapeHtml(e.ip||e.target||'')+'</td></tr>';
    });
    var cap=_uidCapped(rows, 5);
    el.innerHTML='<table class="table table-sm align-middle mb-0"><thead><tr>'  // nosemgrep
      +'<th class="small">When</th><th class="small">Event</th><th class="small">User</th><th class="small">Detail</th><th class="small">IP</th></tr></thead><tbody>'+cap.rows+'</tbody></table>'+cap.more;
  }).catch(function(err){ el.innerHTML=_uidFailHtml('Could not load events.', err); });  // nosemgrep - _uidFailHtml escapes
}
function loadSecurityLog(which, jail){
  var el=document.getElementById('sec-log'); if(!el) return;
  // Raw logs is collapsed until wanted: a jail's "view log" opens it, so the log shows where it lands.
  var card=el.closest ? el.closest('details') : null; if(card) card.open=true;
  var hdr=document.getElementById('sec-log-title');
  if(hdr) hdr.textContent = (which==='fail2ban' && jail) ? tf('fail2ban activity — {jail}', {jail: jail}) : '';
  _r21cLogNote(el, 'Loading…');
  var url=secBase()+'/log?which='+encodeURIComponent(which);
  if(jail) url += '&jail='+encodeURIComponent(jail);
  fetch(url).then(function(r){return r.json();}).then(function(d){  // nosemgrep
    // A read that FAILED answers {text:"", error:...}; "(log is empty)" there told an admin an
    // unreachable host had no SSH or ban activity, on the card that exists to show attacks.
    if(!d || d.error){ _r21cLogNote(el, 'Could not read the log.'); return; }
    if(d.text){
      el.removeAttribute('data-i18n-text');   // a log, not a note, from here on (see setLang)
      el.textContent=d.text;   // textContent: raw log is never HTML
    } else _r21cLogNote(el, '(log is empty)');
    el.scrollTop=el.scrollHeight;
    if(el.scrollIntoView) el.scrollIntoView({behavior:'smooth',block:'nearest'});
  }).catch(function(){ _r21cLogNote(el, 'Could not read the log.'); });
}
// The log <pre>'s own notes, through t() (the translator skips a <pre>) and named in data-i18n-text,
// so a live language switch renders them again: they stayed in the page's first language.
function _r21cLogNote(el, key){
  el.setAttribute('data-i18n-text', key);
  el.textContent=t(key);
}

// "update available" badge links to #updates, so a hash pointing at a card opens its tab and
// scrolls to it. ──
(function(){
  var nav = document.getElementById('mtab-nav'); if(!nav) return;
  var TABS = ['overview','controls','network','maintenance','panel','security'];
  // Which tab holds a given card is read from the DOM, not from a list kept by hand. There WAS a
  // hand-kept map here, naming four ids; every other card on the page — the whole Security tab
  // among them — fell through it to show('overview'), so a link straight to one opened the wrong
  // tab and scrolled to an element that was display:none. That is how the command palette's
  // Banned IPs / Top offenders / Recent security events entries shipped landing on nothing.
  // The cards already carry data-mtab, so asking the element which section it is in cannot drift
  // the way a second copy of that mapping did.
  function tabOf(id){
    if(!id) return null;
    var el = document.getElementById(id); if(!el) return null;
    var sec = el.closest('[data-mtab]');   // the card itself, or the card an inner div lives in
    return sec ? sec.getAttribute('data-mtab') : null;
  }
  var _secLoaded = false, _fwLoaded = false;
  function _fwFirstRead(){ if (window.refreshFirewall) refreshFirewall(); }
  // At phone width the pills scroll sideways (five of them are ~630px in a 343px bar), and a tab
  // opened by a link or a #hash could be the one out of sight. Scrolled into the bar, sideways
  // only: scrollIntoView would move the page too.
  function pillIntoView(tab){
    var ab = nav.querySelector('[data-mtab-btn="' + tab + '"]');
    if (!ab) return;
    var nr = nav.getBoundingClientRect(), br = ab.getBoundingClientRect();
    if (br.left < nr.left || br.right > nr.right) nav.scrollLeft += br.left - nr.left - 16;
  }
  // The firewall's cards render as "Loading…": the page makes no firewall read while it loads (a
  // host that is down would hold the whole page up), so the first opening of a tab that shows one
  // reads it — the Network tab's rules, or the Security tab's Blocked IPs; one read paints both.
  // remote_firewall.js loads AFTER this file, and a #network link opens the tab from here while
  // the page is still parsing, so before DOMContentLoaded the read waits for it.
  var FW_TABS = ['network', 'security'];
  function firstOpen(tab){
    if (tab === 'security' && !_secLoaded && window.loadSecurity) { _secLoaded = true; loadSecurity(); }
    if (FW_TABS.indexOf(tab) < 0 || _fwLoaded) return;
    _fwLoaded = true;
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', _fwFirstRead);
    else _fwFirstRead();
  }
  function show(tab){
    document.querySelectorAll('[data-mtab]').forEach(function(el){
      el.style.display = (el.getAttribute('data-mtab') === tab) ? '' : 'none';
    });
    nav.querySelectorAll('[data-mtab-btn]').forEach(function(b){
      b.classList.toggle('active', b.getAttribute('data-mtab-btn') === tab);
    });
    pillIntoView(tab);
    firstOpen(tab);
    try { history.replaceState(null, '', '#' + tab); } catch(e){}
  }
  nav.addEventListener('click', function(e){
    var b = e.target.closest('[data-mtab-btn]'); if(b) show(b.getAttribute('data-mtab-btn'));
  });
  function openHash(fallback){
    var h = (location.hash || '').replace('#','');
    // Only a tab this page actually offers: the panel host's Security tab is not rendered for a
    // non-superadmin, and #security would otherwise open an empty tab and fire its 403 reads.
    if (TABS.indexOf(h) >= 0 && nav.querySelector('[data-mtab-btn="' + h + '"]')) { show(h); return; }
    var tab = tabOf(h);
    if (tab) {
      show(tab);
      // AFTER show(): until its tab is open the card is display:none, and scrolling to a hidden
      // element does nothing at all — silently, which is what made this hard to notice.
      var el = document.getElementById(h);
      // A card that is collapsed (Raw logs) opens too: a link to it landed on a closed box.
      var fold = (el && el.closest) ? el.closest('details') : null; if(fold) fold.open = true;
      if(el) el.scrollIntoView();
      return;
    }
    if (fallback) { show('overview'); }
  }
  openHash(true);
  // The ?update= of this page's address, removed from it at once (the other parameters and the #tab kept). Left in
  // place, every later load of that address asked again: the reload after the panel's restart, a refresh, Back.
  function rmTakeUpdateParam(){
    var params = new URLSearchParams(location.search), want = params.get('update');
    if (want === null) return null;
    params.delete('update');
    var rest = params.toString();
    try { history.replaceState(history.state, '', location.pathname + (rest ? '?' + rest : '') + location.hash); } catch(e){}
    return want;
  }
  // A link's request to update, taken once. ?update=panel asks offerPanelUpdate (remote_manage_host.js), which opens
  // the confirmation only while the update check still offers one; ?update=os opens Install updates.
  function rmUpdateFromLink(){
    var want = rmTakeUpdateParam();
    if (want === 'os' && typeof window.runUpdates === 'function') window.runUpdates();
    else if (want === 'panel' && typeof window.offerPanelUpdate === 'function') window.offerPanelUpdate();
  }
  // The Updates page's Update now (routes/updates.py) lands here with ?update=os or ?update=panel: the card's own
  // confirmation opens, once every script of the page has loaded (see rmUpdateFromLink).
  window.addEventListener('load', rmUpdateFromLink);
  // Following a #card link while ALREADY on this page changes the hash without reloading, so the
  // banner's link would otherwise do nothing for the host you happen to be looking at.
  window.addEventListener('hashchange', function(){ openHash(false); });
  // Added as an "existing" remote → land on Host Controls and auto-run the LinuxGSM scan.
  try {
    if (new URLSearchParams(location.search).get('scan') === '1') {
      show('controls');
      var sc = document.getElementById('disc-scan-btn'); if (sc) sc.scrollIntoView({block:'center'});
      setTimeout(function(){ if (window.scanExisting) scanExisting(); }, 250);
    }
  } catch(e){}
})();
// Click a game server's connect address to copy the full ip:port.
document.addEventListener('click', function(ev){
  var el = ev.target.closest('.copy-addr'); if(!el) return;
  if(window.copyText) window.copyText(el.getAttribute('data-copy'), tf('Copied {text}', {text: el.getAttribute('data-copy')}));
});
function barColor(p){ if(p>=85) return '#f85149'; if(p>=60) return '#d29922'; return '#3fb950'; }
function fmtGB(b){ return (b/1073741824).toFixed(1)+' GB'; }  // NOPMD

var coresBuilt = 0;
function buildCores(n){
  var w = document.getElementById('cpu-cores'); w.innerHTML='';
  for(var i=0;i<n;i++){
    var r=document.createElement('div'); r.className='core-row';
    r.innerHTML='<span class="core-label">cpu'+i+'</span>'  // nosemgrep - i18n-ignore: a core's name, as the kernel names it
      +'<span class="core-track"><span class="core-fill" id="core-fill-'+i+'"></span></span>'
      +'<span class="core-val" id="core-val-'+i+'">0%</span>';
    w.appendChild(r);
  }
  coresBuilt=n;
}
// Consecutive /live requests that got no JSON answer at all (see the .catch below).
var _r29c_liveMiss = 0;
// Polls sent, and the newest one whose answer was used. The poll runs every 2 s whether or not the
// last one has answered, so on a slow host the answers can come back out of order: an older good
// reading landing after a newer failure hid the paused note and painted the host Reachable, and
// reset the miss count between two misses. An answer older than one already used is dropped.
var _r30c_liveSent = 0, _r30c_liveUsed = 0;
function _r30c_liveOld(mine){
  if(mine < _r30c_liveUsed) return true;
  _r30c_liveUsed = mine;
  return false;
}
function pollLive(){
  var mine = ++_r30c_liveSent;
  // The paused note for an `error` reply: the route's own sentence for a cause other than "the host
  // did not answer" (a changed host key), else which of the two failures it was.
  function said(d){
    if(d.code && d.code !== 'host_unreachable' && d.message) return d.message;
    return d.unreachable
      ? t('Live figures are paused — the host did not answer. The numbers below are the last reading.')
      : t('Live figures are paused — the last read failed.');
  }
  fetch(MOUNT + '/api/remote/'+REMOTE_ID+'/live').then(r=>r.json()).then(d=>{
    if(_r30c_liveOld(mine)) return;
    _r29c_liveMiss = 0;
    // A read that failed used to arrive as zeros and render an idle-looking host. The route
    // refuses to publish those now, so `error` is what a dead host looks like here — and the
    // card has to SAY so: silently leaving the last good numbers on screen is a live display
    // of a reading nobody took.
    var stale = document.getElementById('live-stale');
    if(d.error){
      // Not on the panel host's own page: a failed local read is not "cannot reach this host over
      // SSH" about the machine that is serving this page (a good read still paints it Reachable).
      // A changed host key or a cut-off read is flagged unreachable too, and `code` says which:
      // "the host did not answer" sent the operator to wait when they need Re-trust host key.
      // The badge's tooltip too: "cannot reach this host over SSH" about a host the panel refused.
      if(d.unreachable && !window.IS_LOCAL) _r18cPaintHostBadge(false, d);
      if(stale){ stale.textContent = said(d); stale.style.display=''; }
      return;
    }
    if(stale){ stale.textContent=''; stale.style.display='none'; }
    _r18cPaintHostBadge(true);
    _livePaintCpu(d);
    _livePaintMemory(d);
    _livePaintDisk(d);
  }).catch(function(){
    // No answer at all — the panel restarting (an update, Apply & restart) answers the proxy's 502
    // text, which is not JSON, and a phone that lost its network rejects the fetch. Only an
    // `error` reply reached the note, so through either the card kept the last figures beside its
    // "realtime" dot. Said on the second miss in a row, as install_progress.js does, so a single
    // dropped request does not flicker it.
    if(_r30c_liveOld(mine)) return;
    _r29c_liveMiss += 1;
    var stale = document.getElementById('live-stale');
    if(stale && _r29c_liveMiss >= 2){ stale.textContent = t('Live figures are paused — the last read failed.'); stale.style.display=''; }
  });
}
// The header's reachability badge, from what this page's own live read just found. Rendered once,
// it kept saying "Reachable" for as long as the page stayed open on a host that had since died.
// English, as the template renders it: the page's translator swaps the text node and the title.
// `d`: the failed read, whose reason is the tooltip when it is not the network (a changed host key).
function _r18cPaintHostBadge(up, d){
  var said = (d && d.code === 'host_key_mismatch') ? d.message : '';
  var b = document.getElementById('remote-status');
  if(!b) return;
  b.className = 'badge ' + (up ? 'bg-success' : 'bg-danger');
  b.textContent = up ? 'Reachable' : 'Unreachable';
  // The panel's own machine is read through the local transport, not SSH (never painted down here).
  b.setAttribute('title', up ? (window.IS_LOCAL ? 'The panel is running on this host' : 'The panel can reach this host over SSH')
                             : (said || 'The panel cannot reach this host over SSH'));
}
// One /live reading onto the card, for pollLive: the CPU and its cores, RAM and swap, the disk.
function _livePaintCpu(d){
  var ov=d.cpu_overall||0;
  document.getElementById('cpu-overall-val').textContent=ov;
  var ob=document.getElementById('cpu-overall-bar'); ob.style.width=ov+'%'; ob.style.backgroundColor=barColor(ov);
  var cl=document.getElementById('cpu-cores-label');
  cl.textContent=(d.core_count||(d.cpu_cores||[]).length)+' ';
  var cw=document.createElement('span'); cw.textContent=t('cores'); cl.appendChild(cw);   // "8 cores" matched no key
  var cores=d.cpu_cores||[];
  if(cores.length!==coresBuilt) buildCores(cores.length);
  cores.forEach(function(p,i){
    var f=document.getElementById('core-fill-'+i), v=document.getElementById('core-val-'+i);
    if(f){ f.style.width=p+'%'; f.style.backgroundColor=barColor(p); }
    if(v) v.textContent=p+'%';
  });
}
function _livePaintMemory(d){
  var rp=d.ram_percent||0;
  document.getElementById('ram-val').textContent=rp;
  var rb=document.getElementById('ram-bar'); rb.style.width=rp+'%'; rb.style.backgroundColor=barColor(rp);
  document.getElementById('ram-detail').textContent=tf('{used} / {total} used', {used: fmtGB(d.ram_used||0), total: fmtGB(d.ram_total||0)});
  var sp=d.swap_percent||0;
  document.getElementById('swap-val').textContent=sp;
  var sb=document.getElementById('swap-bar'); sb.style.width=sp+'%'; sb.style.backgroundColor=barColor(sp);
  document.getElementById('swap-detail').textContent=d.swap_total?tf('{used} / {total} used', {used: fmtGB(d.swap_used||0), total: fmtGB(d.swap_total)}):'No swap configured';
}
function _livePaintDisk(d){
  var dp=d.disk_percent||0;
  document.getElementById('disk-val').textContent=dp;
  var db=document.getElementById('disk-bar'); db.style.width=dp+'%'; db.style.backgroundColor=barColor(dp);
  document.getElementById('disk-detail').textContent=d.disk_total?tf('{used} / {total} used', {used: fmtGB(d.disk_used||0), total: fmtGB(d.disk_total)}):'—';
}
function isSecurityPkg(p){ return ((p.suite||'').indexOf('-security') >= 0); }
// Render one check result into the OS Updates card. `note` is the provenance line — a forced check
// says nothing (you just ran it), a cached one says when it was last asked — so the card can show
// what the host has waiting on page load WITHOUT making the load wait on `apt update`.
function renderUpdates(d, note){
  var el=document.getElementById('update-info'); if(!el) return;
  // Number(): `n` goes into innerHTML below. The API sends an int; the coercion at the sink makes
  // that this line's guarantee, not the server's (nags.js does the same).
  var n=Number(d.count)||0, pkgs=d.packages||[];
  var sec=pkgs.filter(isSecurityPkg).length;
  var head=(n ? '<div class="mb-1"><span class="text-warning"><i class="bi bi-exclamation-triangle-fill"></i> '
                + n + ' <span>' + (n===1?'update available':'updates available') + '</span></span>'
                + (sec ? ' <span class="badge bg-danger fw-normal">'+sec+' <span>security</span></span>' : '')
                + '</div>'
              : '<div class="text-success"><i class="bi bi-check-circle"></i> System is up to date.</div>')
         + (note ? '<div class="text-secondary fs-r68">'+escapeHtml(note)+'</div>' : '');
  var rows=!n ? '' : '<div class="mh-200px overflow-auto">' + pkgs.map(function(p){
    var ver = p.from ? (escapeHtml(p.from)+' → <span class="text-success">'+escapeHtml(p.version)+'</span>')
                     : escapeHtml(p.version||'');
    return '<div class="ff-mono fs-r72 lh-15">'
         + '<span class="'+(isSecurityPkg(p)?'text-danger':'text-info')+'">'
         + escapeHtml(p.label||p.name)+'</span> '+ver+'</div>';   // label: "libx11-6 (i386)" beside its amd64 row
  }).join('') + '</div>';
  el.innerHTML=head+rows+renderDeferred(d, n);   // nosemgrep — composed from escapeHtml()'d values
  // ...and the button follows the count. Offering "Install updates" on a host the panel has just
  // reported as up to date is an action whose only possible outcome is a progress modal that says
  // "0 upgraded, 0 newly installed" — the control should carry what the card already knows.
  setInstallUpdatesState(n > 0 ? 'available' : 'uptodate');
}
// What apt holds back from this host (Ubuntu's phased rollout, or kept back): listed apart, under
// the count, because an upgrade will not install them yet and the panel never forces them. They are
// not in `n`, so a host with only these reads "up to date" and Install stays disabled. A simulation
// that could not be read leaves every package counted (as before) and says the split is unknown.
function renderDeferred(d, n){
  var held=d.deferred||[];
  if(!held.length){
    return (d.deferred_known===false && n)
      ? '<div class="text-secondary mt-1 fs-r68"><span>'
        + "Couldn't read which of these apt is holding back."
        + '</span></div>' : '';
  }
  return '<div class="mt-2" id="update-deferred"><div class="text-secondary fs-r72">'
       + '<i class="bi bi-hourglass-split"></i> <span>'
       + "Held back by apt (Ubuntu's phased rollout, or kept back) — an upgrade does not install these yet."
       + '</span></div><div class="mh-120px overflow-auto">' + held.map(function(p){
    return '<div class="text-secondary ff-mono fs-r72 lh-15">'
         + escapeHtml(p.label||p.name) + (p.version ? ' '+escapeHtml(p.version) : '') + '</div>';
  }).join('') + '</div></div>';
}
// available → enabled. uptodate → disabled, saying why. unknown → enabled, because a check that
// failed is not evidence there is nothing to do, and forcing the upgrade by hand is a legitimate
// way out of exactly that state.
function setInstallUpdatesState(state){
  var b=document.getElementById('btn-install-updates'); if(!b) return;
  b.disabled = (state === 'uptodate');
  b.title = state === 'uptodate' ? 'Nothing to install — the system is up to date.'
          : state === 'unknown'  ? "The last check didn't complete — you can still run the upgrade."
          : 'Install the updates found by the last check.';
}
// Force a fresh check (the Check button): runs `apt update` on the host, so it's the slow path.
var _updatesAsked = false;   // a forced check outranks the cached fill, whichever lands first
function checkUpdates(){
  var el=document.getElementById('update-info'); el.textContent='Checking…';
  _updatesAsked = true;
  fetch(MOUNT+'/api/remote/'+REMOTE_ID+'/check-updates').then(r=>r.json())
    .then(d=>{
      // A check that FAILED returns an empty list, exactly like a clean host — saying "up to date"
      // there would report a state nobody actually managed to read. Only a positive `ok` is a
      // reading: a host the panel could not reach answers {success:false, unreachable:true} with
      // no `ok` key at all, and `d.ok===false` let that through to a green "System is up to date."
      // with Install disabled as "Nothing to install".
      if(d.ok!==true){
        // A changed host key or a cut-off read: the route's own sentence (in the viewer's
        // language) names the way out, where "apt may be busy. Try again" sent them to retry.
        var why = d.code;
        if(why && why !== 'host_unreachable' && d.message) el.innerHTML='<span class="text-warning"><i class="bi bi-exclamation-triangle"></i> '  // nosemgrep
          + escapeHtml(d.message) + '</span>';
        else if(d.unreachable) el.innerHTML='<span class="text-warning"><i class="bi bi-exclamation-triangle"></i> '  // nosemgrep
          + "Couldn't reach the host — its update state is unknown.</span>";
        else el.innerHTML='<span class="text-warning"><i class="bi bi-exclamation-triangle"></i> '  // nosemgrep
          + "Couldn't read the package list — apt may be busy. Try again in a minute.</span>";
        setInstallUpdatesState('unknown'); return; }
      renderUpdates(d, d.note||'');
      if(window.osUpdatesNagCheck) window.osUpdatesNagCheck();   // the banner reflects this too
    })
    .catch(function(){ el.textContent='Check failed'; setInstallUpdatesState('unknown'); });
}
// Page load: show what the last check found, from the panel's own memory. No apt, no SSH — the
// daily sweep already asked, and an empty card until you press Check is not an answer.
(function(){
  if(!document.getElementById('update-info')) return;
  fetch(MOUNT+'/api/remote/'+REMOTE_ID+'/updates-cached').then(function(r){ return r.json(); })
    .then(function(d){
      var el=document.getElementById('update-info'); if(!el || _updatesAsked) return;
      // An error reply (a denial, the catch-all's 500) is not "never checked": leave the card empty,
      // as a failed request does, rather than say "Not checked yet". Install updates is not left as
      // the template drew it, though (disabled, "Checking for updates…" while nothing is checking):
      // nothing is known, so it is usable, as after a Check that failed.
      if(d && d.error){ setInstallUpdatesState('unknown'); return; }
      if(!d || !d.known){
        el.innerHTML='<span class="text-secondary">Not checked yet — press Check.</span>';  // nosemgrep
        // Never checked is not "up to date" — leave the button usable rather than disabling it
        // on the strength of a reading nobody has taken.
        setInstallUpdatesState('unknown');
        return;
      }
      renderUpdates(d, tf('Last checked {when}', {when: window.agoText(d.at)}));
    }).catch(function(){ if(!_updatesAsked) setInstallUpdatesState('unknown'); });
})();
var _osuTimer=null, _osuStale=0, _osuMiss=0;
// A status poll that did not READ the host: the route's exception answer (`error`), an unread log
// (`unread`: Tailscale SSH and the panel host return "" rather than raising), or a `done` with no
// sentinel exit code behind it. None of them is the update finishing or stopping.
function _osuPollUnread(d){
  return !!(d.error || d.unread || (d.done && typeof d.rc !== 'number'));
}
function runUpdates(){
  confirmDialog({title:'Install updates', icon:'arrow-up-circle', confirmClass:'btn-primary', confirmLabel:'Install updates',
    bodyText:'Install all available updates on this host? You can watch it live in a popup; it runs '
      + 'unattended and answers prompts safely (keeps your config files, assumes yes), so it never '
      + 'gets stuck waiting.',
    // A step_up_required route: a stale sign-in confirms the password in a dialog first (step_up_form.js).
    onConfirm:function(){ if(window.stepUpThen) window.stepUpThen(_startOsUpdate, window.STEP_UP_TOTP === true); else _startOsUpdate(); }});
}
function _startOsUpdate(){
  if(_osuTimer){ clearTimeout(_osuTimer); _osuTimer=null; }
  _osuStale=0; _osuMiss=0;
  var logEl=document.getElementById('osu-log'), stEl=document.getElementById('osu-state'),
      spin=document.getElementById('osu-spin');
  if(logEl) logEl.textContent='';
  if(stEl){ stEl.className='small mb-2 text-secondary'; stEl.innerHTML='<i class="bi bi-hourglass-split"></i> Starting…'; }
  if(spin) spin.style.display='';
  var m=document.getElementById('os-update-modal');
  if(m && window.bootstrap) bootstrap.Modal.getOrCreateInstance(m).show();
  var info=document.getElementById('update-info'); if(info) info.textContent='Installing updates… (watch the popup)';
  fetch(MOUNT+'/api/remote/'+REMOTE_ID+'/os-update/start',{method:'POST'}).then(function(r){return r.json();})
    .then(function(d){
      if(!d.success){ _r31j_osuNotStarted(spin, stEl, d.message||'Couldn\'t start.'); return; }
      _pollOsUpdate();
    }).catch(function(){ _r31j_osuNotStarted(spin, stEl, 'Couldn\'t start the update.'); });
}
// A start the route refused (an update the panel did not start is running, the "is one running"
// probe went unanswered, a reboot is under way, the host is unreachable) or never answered: the
// popup says why, and so does the card. The card's "Installing updates… (watch the popup)" was
// written before the request and stayed, about an update the panel never started.
function _r31j_osuNotStarted(spin, stEl, said){
  if(spin) spin.style.display='none';
  if(stEl){ stEl.className='small mb-2 text-danger'; stEl.textContent=said; }
  var info=document.getElementById('update-info');
  if(info) info.textContent=said;
}
function _pollOsUpdate(){
  fetch(MOUNT+'/api/remote/'+REMOTE_ID+'/os-update/status').then(function(r){return r.json();})
    .then(function(d){
      var logEl=document.getElementById('osu-log'), stEl=document.getElementById('osu-state'),
          spin=document.getElementById('osu-spin');
      // One failed read ended the watch: the route's fallback says done:true, rc:null, log:"", so
      // the popup wiped apt's output, announced "Finished with errors (exit null)", offered the
      // reboot banner and stopped polling while dpkg was still unpacking (tailscaled restarting
      // mid-upgrade is enough). An unread poll keeps the last log, is not counted towards the
      // "ended without a marker" verdict, and polls again; only a long silence ends the watch.
      if(_osuPollUnread(d)){
        if(_osuLostContact(spin, stEl)) return;
        _osuTimer=setTimeout(_pollOsUpdate, 3000);
        return;
      }
      _osuMiss=0;
      if(logEl){ var atBottom=logEl.scrollTop+logEl.clientHeight >= logEl.scrollHeight-30;
        logEl.textContent=d.log||'';                     // textContent: apt output is never HTML
        if(atBottom) logEl.scrollTop=logEl.scrollHeight; }
      if(d.done){ _osuShowDone(d, spin, stEl); return; }
      // Only a definite "apt is not running" counts towards giving up; an unanswered probe
      // (running null) is neither.
      _osuStale = d.running === true ? 0 : d.running === false ? (_osuStale+1) : _osuStale;
      if(!_osuStillRunning(d, spin, stEl)) return;
      _osuTimer=setTimeout(_pollOsUpdate, 1500);
    }).catch(function(){
      // A rejected fetch or a reply that is not JSON (the panel itself not answering) is an unread
      // poll too: it polled every 3 s for the page's life, never counted towards the two minutes.
      if(_osuLostContact(document.getElementById('osu-spin'), document.getElementById('osu-state'))) return;
      _osuTimer=setTimeout(_pollOsUpdate, 3000);
    });
}
// An unread status poll, for _pollOsUpdate: counted, and said so. True once 40 in a row - two
// minutes of silence - have ended the watch.
function _osuLostContact(spin, stEl){
  _osuMiss++;
  if(_osuMiss>=40){ if(spin) spin.style.display='none';
    if(stEl){ stEl.className='small mb-2 text-warning';
      stEl.textContent='Lost contact with the host for two minutes. The update may still be running — reopen this later to check.'; }
    return true; }
  if(stEl){ stEl.className='small mb-2 text-warning';
    stEl.textContent='Lost contact with the host — still watching…'; }
  return false;
}
// The update finished: say how, in the popup and on the card, then re-check and raise the
// reboot banner if the update left one due.
function _osuShowDone(d, spin, stEl){
  if(spin) spin.style.display='none';
  var ok=(d.rc===0);
  if(stEl){ stEl.className='small mb-2 '+(ok?'text-success':'text-danger');
    stEl.innerHTML=ok?'<i class="bi bi-check-circle-fill"></i> Updates installed.'  // nosemgrep
                     :'<i class="bi bi-x-circle-fill"></i> '+tfHtml('Finished with errors (exit {rc}) — see the log above.', {rc: d.rc}); }
  var info=document.getElementById('update-info');
  if(info) info.innerHTML=ok?'<span class="text-success"><i class="bi bi-check-circle"></i> Updates installed — re-checking…</span>'
                            :'<span class="text-danger">Update finished with errors — see the popup.</span>';
  // Re-check after a beat so the "installed" note is readable; a full-upgrade should now show 0.
  if(ok && typeof checkUpdates==='function') setTimeout(checkUpdates, 1500);
  _osuRebootNag();
}
function _osuRebootNag(){
  if(window.rebootNagCheck){ if(IS_LOCAL && window.LOCAL_HOST_ID!=null && window.LOCAL_HOST_CTL) rebootNagCheck(window.LOCAL_HOST_ID,'the panel host');
                             else if(!IS_LOCAL) rebootNagCheck(REMOTE_ID, REMOTE_NAME); }   // kernel update -> banner
}
// Not done yet. False once apt has been definitely not running for three polls in a row, which
// ends the watch; otherwise the popup says it is installing while apt is running.
function _osuStillRunning(d, spin, stEl){
  if(_osuStale>=3){ if(spin) spin.style.display='none';
    if(stEl){ stEl.className='small mb-2 text-warning';
      stEl.innerHTML='<i class="bi bi-exclamation-triangle"></i> The update process ended without a completion marker — check the log.'; }
    return false; }
  if(stEl && d.running){ stEl.className='small mb-2 text-secondary';
    stEl.innerHTML='<i class="bi bi-hourglass-split"></i> Installing… (safe to close this popup — it keeps running)'; }
  return true;
}
// The Power card's two buttons open the one reboot dialog (nags.js rebootHost): it asks who is on,
// shows what the reboot would do to each server, and offers to wait for everyone to leave. They
// differ only in which choice is the primary button.
function _rebootLabel(){ return IS_LOCAL ? 'the panel host' : REMOTE_NAME; }
function rebootRemote(){
  if (window.rebootHost) window.rebootHost(REMOTE_ID, _rebootLabel(), IS_LOCAL, {prefer: 'now'});
}
function rebootRemoteWhenEmpty(){
  if (window.rebootHost) window.rebootHost(REMOTE_ID, _rebootLabel(), IS_LOCAL, {prefer: 'when_empty'});
}
if (window.rebootStateWatch) { window.rebootStateWatch(REMOTE_ID, _rebootLabel(), IS_LOCAL); }
