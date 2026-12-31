// SSH/connection, specs, panel-host controls, diagnostics, DB, auto-updates
// Split out of one 86KB file; these load in order and behave as one script.
// ── SSH / connection ──
function retrustHostKey(){
  confirmDialog({title:'Clear pinned host key', icon:'key', confirmClass:'btn-warning', confirmLabel:'Clear host key',
    bodyText:'Clear the pinned SSH host key for this server?\n\nOnly do this if YOU reinstalled or rebuilt the server. The next connection will trust and pin whatever host key the server presents.',
    onConfirm:function(){ _rmhStepUp(function(){
      var m=document.getElementById('hostkey-msg'); m.innerHTML='<span class="text-secondary"><i class="bi bi-arrow-repeat"></i> Clearing…</span>';
      fetch(MOUNT+'/api/remote/'+REMOTE_ID+'/retrust-hostkey',{method:'POST'}).then(r=>r.json())
        .then(d=>{ m.innerHTML='<span class="text-'+(d.success?'success':'danger')+'">'+escapeHtml(d.message||(d.success?'Done — the next connection re-pins the key':'Failed'))+'</span>'; })  // nosemgrep
        .catch(()=>{ m.innerHTML='<span class="text-danger">Request failed.</span>'; });
    }); }});
}
var SSH_LABELS={allow:'open (allow)',limit:'rate-limited (limit)',off:'disabled — tailnet only'};
// What the card says public SSH IS. `mode` is read from UFW's rule list, so it describes the
// firewall only when the firewall is on: remote_public_ssh_status answers mode "off" for an
// INACTIVE UFW (no rule rows), and "off" was printed as "disabled — tailnet only" about a host
// with sshd on 0.0.0.0:22 and nothing in front of it — a fresh cloud VPS, or any `ufw disable`.
function sshModeLabel(d){
  if(!d || d.error || d.unreachable) return 'unknown';
  if(d.installed === false) return 'not filtered — UFW is not installed';
  if(d.active !== true) return 'not filtered — UFW is inactive';
  return SSH_LABELS[d.mode]||d.mode||'unknown';
}
// Named as refreshSection's `afterName` at all four call sites below. refreshSection only
// re-runs a callback when one is given, and this is the only thing that fills the card's
// live state — it ran ONCE, at load. So after Migrate to Tailscale SSH, Enable/Disable
// Tailscale SSH or Allow tailscale0, the swap brought back the raw server render and the
// card read `Currently: …` (a literal ellipsis), with the Allow/Limit/Disable buttons
// losing their current-mode marking, until a full page reload.
function loadSshStatus(){
  var el=document.getElementById('ssh-mode'); if(!el) return;
  fetch(MOUNT+'/api/remote/'+REMOTE_ID+'/ssh-status').then(r=>r.json())
    .then(d=>{
      el.textContent = sshModeLabel(d);
      _r26bSshPortNow(d);
      _r32bPublicPorts(d);
      // Reflect the CURRENT public-SSH mode on the buttons: the active mode's button is
      // marked active + disabled (you're already in that state — clicking it is a no-op).
      // Other buttons become clickable again, EXCEPT the "off" button when it's disabled
      // by the lock-out guard (data-lockdown), which must stay disabled.
      // Only when UFW is ACTIVE is any mode "current": with it inactive or absent the rules
      // enforce nothing, and marking "Disable (tailnet-only)" as the state already in force
      // greyed out the card's one control on a host with port 22 open to the internet.
      var enforced = !d.error && d.active === true;
      document.querySelectorAll('[data-ssh-btn]').forEach(function(b){
        var isCur = enforced && b.getAttribute('data-ssh-btn') === d.mode;
        b.classList.toggle('active', isCur);
        if (isCur) { b.disabled = true; b.setAttribute('aria-current', 'true'); }
        else if (!b.hasAttribute('data-lockdown')) { b.disabled = false; b.removeAttribute('aria-current'); }
      });
      // "Close public panel port" is a no-op once the port is already closed — disable it.
      // But `panel_port_open === false` now means one of two things, and only one of them is a
      // fact: the route sets `unreachable` when it could not read the firewall at all, and in that
      // case the port state is unknown rather than closed. Saying "already closed — the panel is
      // tailnet-only" about a host nobody could read is the reassurance an operator acts on.
      var cp = document.getElementById('close-panel-btn');
      if (cp && !cp.hasAttribute('data-hard-disabled')) {
        if (d.unreachable) {
          cp.disabled = true;
          cp.title = 'The panel could not read this host’s firewall, so the public port state is unknown.';
        } else if (!d.error && d.active !== true) {
          // No rule is closing anything while UFW is off, so "already closed" is the one thing
          // that cannot be said. Closing the port here would also do nothing.
          cp.disabled = true;
          cp.title = 'UFW is not active on this host, so no firewall rule keeps the panel port closed — the panel is reachable on its public port.';
        } else if (d.panel_port_open === false) {
          cp.disabled = true;
          cp.title = _r13c_closedPortTitle(cp.getAttribute('data-funnel'));
        } else if (d.panel_port_open === true) {
          cp.disabled = false;
          cp.title = '';
        }
      }
    })
    .catch(()=>{ el.textContent='unknown'; _r26bSshPortNow(null); _r32bPublicPorts(null); });
}
// The ports the Public SSH card acts on (hosts._r32b_public_ssh_ports: every port sshd serves, and
// the one the panel dials it on). It said "port 22" whatever sshd served, and so did its actions.
// Kept for the Disable question, which names them; '' until read, shown as unknown.
var _r32bSshPorts = '';
function _r32bPublicPorts(d){
  var ps=(d && Array.isArray(d.ssh_ports)) ? d.ssh_ports : [];
  _r32bSshPorts = ps.join(', ');
  document.querySelectorAll('[data-ssh-public-ports]').forEach(function(sp){
    sp.textContent = _r32bSshPorts || t('unknown');
  });
}
// The SSH port card, on every host: the row's port is not sshd's. On a Tailscale-SSH host it stays
// 22 (tailscaled's) after a move, the panel host's row is created with 22 and never read from sshd,
// and on any host the server-rendered number went stale after a move until a reload. ssh-status
// reads sshd's own ports; [] or no answer is "unknown", never the row's port.
function _r26bSshPortNow(d){
  var pn=document.getElementById('ssh-port-now');
  if(!pn || !pn.hasAttribute('data-live')) return;
  var ps=(d && Array.isArray(d.sshd_ports)) ? d.sshd_ports : [];
  if(ps.length){
    pn.removeAttribute('data-i18n-text');
    pn.textContent = ps.join(', ');
  } else {
    pn.setAttribute('data-i18n-text', 'unknown');   // a <code>: the walker skips it, setLang renders this
    pn.textContent = t('unknown');
  }
}
// The POSTs below are step_up_required routes: a sign-in past the confirmation window confirms the
// password in a dialog here first (step_up_form.js's window.stepUpThen), so the page stays put. Without
// it the server's 403 still sends the tab to the confirm page and back.
function _rmhStepUp(go){ if(window.stepUpThen) window.stepUpThen(go, window.STEP_UP_TOTP === true); else go(); }
function sshMode(mode){
  var run = function(){ _rmhStepUp(runNow); };
  var runNow = function(){
    var el=document.getElementById('ssh-msg'); el.textContent='Applying…'; el.className='small mt-1 text-secondary';
    fetch(MOUNT+'/api/remote/'+REMOTE_ID+'/ssh-mode',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({mode:mode})})
      .then(r=>r.json()).then(d=>{ el.textContent=(d.success?'✓ ':'✗ ')+(d.message||''); el.className='small mt-1 '+(d.success?'text-success':'text-danger'); loadSshStatus(); })
      .catch(()=>{ el.textContent='✗ Failed'; el.className='small mt-1 text-danger'; });
  };
  if(mode==='off'){
    confirmDialog({title:'Disable public SSH', icon:'shield-lock', confirmClass:'btn-danger', confirmLabel:'Disable public SSH',
      bodyText:tf('Disable PUBLIC SSH (port {ports})? SSH will only work over Tailscale after this. Make sure Tailscale SSH works first!', {ports: _r32bSshPorts || t('unknown')}),
      onConfirm:run});
  } else { run(); }
}
// The closed public port's tooltip. data-funnel: the panel's Serve route is on Funnel ("1"), or
// Serve could not be read ("unknown"); either way a closed port is not known to be tailnet-only.
function _r13c_closedPortTitle(funnel){
  if (funnel === 'unknown') return 'The public panel port is already closed. Tailscale Serve could not be read, so whether Funnel makes the panel reachable from the internet is not known.';
  return funnel ? 'The public panel port is already closed, but Funnel is on, so the panel is still reachable from the internet.'
    : 'The public panel port is already closed — the panel is tailnet-only.';
}
function closePanelPort(){
  // data-funnel: the panel's Serve route is on Funnel ("1") or Serve could not be read
  // ("unknown"), so closing this port is not known to make it tailnet-only, and the question
  // must not say it does.
  var cpb=document.getElementById('close-panel-btn');
  var _fun=cpb ? cpb.getAttribute('data-funnel') : null;
  var body=_fun === 'unknown'
    ? 'Close the public web port?\n\nTailscale Serve could not be read just now, so whether Funnel also makes the panel reachable from the internet is not known.'
    : _fun
    ? 'Close the public web port?\n\nFunnel is on for the panel’s Tailscale Serve address, so the panel stays reachable from the internet through it.'
    : 'Close the public web port so the panel is reachable ONLY over your tailnet?\n\nMake sure you can already reach the panel at its Tailscale Serve address — this removes the public way in.';
  confirmDialog({title:'Close public panel port', icon:'shield-lock', confirmClass:'btn-danger', confirmLabel:'Close public port',
    bodyText:body,
    onConfirm:function(){ _rmhStepUp(function(){
      var m=document.getElementById('panel-port-msg'); m.innerHTML='<span class="text-secondary"><i class="bi bi-arrow-repeat"></i> Closing…</span>';
      fetch(MOUNT+'/api/remote/'+REMOTE_ID+'/close-panel-port',{method:'POST'}).then(r=>r.json())
        .then(d=>{ m.innerHTML='<span class="text-'+(d.success?'success':'danger')+'">'+(window.escapeHtml?escapeHtml(d.message):(d.message||''))+'</span>'; if(d.success) loadSshStatus(); })  // nosemgrep
        .catch(()=>{ m.innerHTML='<span class="text-danger">Request failed.</span>'; });
    }); }});
}
function onBindSelect(){
  var sel=document.getElementById('panel-bind-select');
  var wrap=document.getElementById('panel-bind-custom-wrap');
  if(sel && wrap) wrap.style.display = (sel.value === '__custom__') ? '' : 'none';
}
// `host` as it reads before a `:port`: an IPv6 address in brackets (`:::5000` names no address).
function _r18aBracket(host){
  var h=String(host||'');
  return (h.indexOf(':')>=0 && h.charAt(0)!=='[') ? '['+h+']' : h;
}
function changePanelBinding(){
  var pinp=document.getElementById('panel-port-input'); if(!pinp) return;
  var p=Number.parseInt(pinp.value,10);
  if(!(p>=1024 && p<=65535)){ if(window.toast) toast('Pick a port between 1024 and 65535.','warning'); return; }
  var sel=document.getElementById('panel-bind-select');
  var bind = sel ? sel.value : '0.0.0.0';
  if(bind === '__custom__'){
    bind = (document.getElementById('panel-bind-custom').value || '').trim();
    if(!bind){ if(window.toast) toast('Enter the IP address to bind to.','warning'); return; }
  }
  var pretty = _r18aBracket(bind) + ':' + p;     // an IPv6 bind in brackets: `:::5000` names no address
  confirmDialog({title:'Change panel binding', icon:'hdd-network', confirmClass:'btn-warning', confirmLabel:'Change binding',
    bodyText:tf('Change the panel binding to {bind}?\n\nThe panel will briefly restart to apply it. '
      +'Make sure you can still reach it afterward (over Tailscale, or on the new address/port).', {bind: pretty}),
    onConfirm:function(){ _rmhStepUp(function(){ _changePanelBinding(p, bind); }); }});
}
function _changePanelBinding(p, bind){
  var m=document.getElementById('panel-port-change-msg');
  m.innerHTML='<span class="text-secondary"><i class="bi bi-arrow-repeat"></i> Applying…</span>';
  fetch(MOUNT+'/api/panel/change-port',{method:'POST',headers:{'Content-Type':'application/json'},
        body:JSON.stringify({port:p, bind_host:bind})})
    .then(r=>r.json()).then(d=>{
      if(!d.success){ m.innerHTML='<span class="text-danger">'+(window.escapeHtml?escapeHtml(d.message):(d.message||'Failed'))+'</span>'; return; }  // nosemgrep
      // The panel is restarting. Work out where it'll be reachable afterward.
      var target;
      if(d.served_over_tailscale || !location.port){
        target = location.href;                       // same URL (Tailscale Serve / no explicit port)
      } else if(d.port_changed){
        var u=new URL(location.href); u.port=d.new_port; target=u.href;   // direct access → new port
      } else {
        target = location.href;                       // only the bind changed; same URL
      }
      var shownBind = _r18aBracket(d.new_bind);    // as the reply's message: `:::5000` names no address
      m.innerHTML='<span class="text-success">'+tfHtml('Panel restarting on {addr}… reconnecting shortly.', {addr: shownBind+':'+d.new_port})+'</span>';  // nosemgrep
      setTimeout(function(){ location.href=target; }, 7000);   // give the service time to rebind
    })
    .catch(function(){
      // The restart may cut the connection before the response arrives.
      m.innerHTML='<span class="text-warning">'+escapeHtml(location.port
        ? t('The panel is restarting — reconnect in a moment on the new address/port.')
        : t('The panel is restarting — reconnect in a moment.'))+'</span>';
    });
}
function changeSshPort(){
  var inp=document.getElementById('ssh-port-input'); if(!inp) return;
  var p=Number.parseInt(inp.value,10);
  if(!(p>=1 && p<=65535)){ if(window.toast) toast('Enter a port between 1 and 65535.','warning'); return; }
  var bindEl=document.getElementById('ssh-bind-input');
  var bind=bindEl ? (bindEl.value||'').trim() : '';

  confirmDialog({title:'Change SSH port', icon:'door-closed', confirmClass:'btn-primary', confirmLabel:'Change SSH port',
    bodyText:tf(bind
        ? 'Move SSH to port {port} and bind it to {bind} (the panel will roll back if it can\'t reach the host there)?'
        : 'Move SSH to port {port}?', {port: p, bind: bind})
      +'\n\n'+tf('Lockout-safe: the current binding stays in place as a fallback, and the '
      +'firewall and fail2ban are updated to the new port. Once you\'ve confirmed you can reach SSH on '
      +'{port}, close the old port in the firewall rules on the Network tab.', {port: p}),
    onConfirm:function(){ _rmhStepUp(movePort); }});
  function movePort(){
      var m=document.getElementById('ssh-port-msg');
      // One move at a time: the server refuses an overlapping one (409), and a second click while
      // this runs is how an overlapping one happens.
      var btns=document.querySelectorAll('[data-action="changeSshPort"]');
      var busy=function(on){ btns.forEach(function(b){ b.disabled=on; }); };
      busy(true);
      if(m) m.innerHTML='<span class="text-secondary"><i class="bi bi-arrow-repeat"></i> Applying (opening the port, updating sshd + fail2ban, restarting sshd)…</span>';
      fetch(MOUNT+'/api/remote/'+REMOTE_ID+'/ssh-port',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({port:p, bind:bind})})
        .then(function(r){return r.json();}).then(function(d){
          busy(false);
          if(m) m.innerHTML='<span class="text-'+(d.success?'success':'danger')+'">'+(window.escapeHtml?escapeHtml(d.message||''):(d.message||''))+'</span>';  // nosemgrep
          if(window.toast) toast(d.message||(d.success?'SSH port changed':'Failed'), d.success?'success':'danger');
          if(d.success) loadSshStatus();   // the card's live port moved too
        })
        .catch(function(){ busy(false); if(m) m.innerHTML='<span class="text-danger">Request failed.</span>'; });
  }
}
function switchToTailscale(){
  confirmDialog({title:'Migrate to Tailscale SSH', icon:'arrow-repeat', confirmClass:'btn-primary', confirmLabel:'Migrate',
    bodyText:'Switch the panel to Tailscale SSH for this server?\n\nThe connection address becomes the Tailscale IP/DNS and auth switches to Tailscale SSH. Requires Tailscale to be running on the remote.\n\nPublic SSH is then closed in the server\'s firewall: only devices on your tailnet, and addresses a firewall rule names, can sign in over SSH.',
    onConfirm:function(){ _rmhStepUp(_switchToTailscale); }});
}
function _switchToTailscale(){
  var el=document.getElementById('migrate-msg'); el.textContent='Migrating…'; el.className='small mt-1 text-secondary';
  fetch(MOUNT+'/api/remote/'+REMOTE_ID+'/tailscale-migrate',{method:'POST'}).then(r=>r.json())
    .then(d=>{ if(d.success){ el.textContent='✓ '+(d.message||'Migrated'); el.className='small mt-1 text-success'; if(window.toast) toast(d.message||'Migrated', d.public_ssh_closed===false?'warning':'success'); setTimeout(function(){window.refreshSection('#conn-ssh-card', 'loadSshStatus');},1200); } else { el.textContent='✗ '+(d.message||'Failed'); el.className='small mt-1 text-danger'; } })
    .catch(()=>{ el.textContent='✗ Migration failed'; el.className='small mt-1 text-danger'; });
}
// ── System specs (static — fetched once) ──
function specEsc(s){ return window.escapeHtml(s); }
// window.t when the page has it (i18n.js); the label as it is otherwise.
function _r14c_tr(s){ return typeof window.t === 'function' ? window.t(s) : s; }
function renderSpecs(d, el){
  if(!el) return;
  if(!d || d.error){ el.innerHTML = '<div class="col-12 text-danger small">'+(d&&d.error ? tfHtml('Specs unavailable: {why}', {why: d.error}) : escapeHtml(t('Specs unavailable')))+'</div>'; return; }  // nosemgrep
  function tile(label, val, cls){
    if(!val) return '';
    return '<div class="'+(cls||'col-6 col-md-3')+'"><div class="stat-tile h-100"><div class="stat-label">'+label+'</div>'
      +'<div class="rm-spec-val">'+specEsc(val)+'</div></div></div>';
  }
  var cpu = d.cpu + (d.cpu_speed ? '  ·  ' + d.cpu_speed : '');
  var html = tile('Operating System', d.os, 'col-12 col-md-6')
    + tile('Processor', cpu, 'col-12 col-md-6')
    + tile('CPU Cores', d.cores, 'col-6 col-md-3')
    + tile('Memory', d.ram, 'col-6 col-md-3')
    + tile('Disk (/)', d.disk, 'col-6 col-md-3')
    + tile('Kernel', d.kernel, 'col-6 col-md-3')
    + tile('Architecture', d.arch, 'col-6 col-md-3')
    + tile('Virtualization', d.virt, 'col-6 col-md-3')
    + tile('Hostname', d.hostname, 'col-6 col-md-3');
  el.innerHTML = html || '<div class="col-12 text-secondary small">No spec data.</div>';  // nosemgrep
}
fetch(MOUNT + '/api/remote/' + REMOTE_ID + '/specs').then(r=>r.json())
  .then(d=>renderSpecs(d, document.getElementById('specs-body')))
  .catch(()=>renderSpecs({error:'request failed'}, document.getElementById('specs-body')));

// Ubuntu Pro card (shared widget from base.html). Pass the persisted status so the card
// paints instantly instead of blanking to "Checking Ubuntu Pro…"; it then refreshes silently.

// ── Panel-host-only controls (Tailscale SSH, UFW-allow, self-update) ──
function tsSshEnable(){
  confirmDialog({title:'Enable Tailscale SSH', icon:'shield-check', confirmClass:'btn-primary', confirmLabel:'Enable',
    bodyText:'Enable Tailscale SSH? This re-authenticates Tailscale with SSH support enabled.',
    onConfirm:function(){ _rmhStepUp(function(){
      fetch(MOUNT+'/api/server-management/ts-ssh-enable',{method:'POST'}).then(r=>r.json())
        .then(d=>{ if(window.toast) toast(d.message||(d.success?'Enabled':'Failed'), d.success?'success':'danger'); if(d.success) setTimeout(function(){window.refreshSection('#conn-ssh-card', 'loadSshStatus');},800); })
        .catch(()=>{ if(window.toast) toast('Failed to enable Tailscale SSH','danger'); });
    }); }});
}
function tsSshDisable(){
  confirmDialog({title:'Disable Tailscale SSH', icon:'shield-slash', confirmClass:'btn-danger', confirmLabel:'Disable',
    bodyText:'Disable Tailscale SSH?',
    onConfirm:function(){ _rmhStepUp(function(){
      fetch(MOUNT+'/api/server-management/ts-ssh-disable',{method:'POST'}).then(r=>r.json())
        .then(d=>{ if(window.toast) toast(d.message||(d.success?'Disabled':'Failed'), d.success?'success':'danger'); if(d.success) setTimeout(function(){window.refreshSection('#conn-ssh-card', 'loadSshStatus');},800); })
        .catch(()=>{ if(window.toast) toast('Failed to disable Tailscale SSH','danger'); });
    }); }});
}
function ufwAllowTailscale(){ _rmhStepUp(_ufwAllowTailscale); }
function _ufwAllowTailscale(){
  fetch(MOUNT+'/api/server-management/ufw-allow-tailscale',{method:'POST'}).then(r=>r.json())
    .then(d=>{ if(window.toast) toast(d.message||(d.success?'Allowed':'Failed'), d.success?'success':'danger'); if(d.success) setTimeout(function(){window.refreshSection('#conn-ssh-card', 'loadSshStatus');},800); })
    .catch(()=>{ if(window.toast) toast('Failed to configure UFW','danger'); });
}
// A squash-merged subject ends in "(#282)", which is the thing you actually want to read before
// taking an update — the PR says what changed and why, where the subject only names it. Emit the
// "#282" as a link and everything around it as plain text.
//
// Built node by node rather than by splicing markup into a string: the only thing interpolated is
// m[1], which the regex has already constrained to digits, and the repo URL the caller has
// already matched against a repo-shaped https URL. "/pull/<n>" is right even for a number that
// turns out to be an issue — GitHub redirects that way, not the other.
function appendSubject(li, text, repo){
  if(!repo){ li.appendChild(document.createTextNode(text)); return; }
  var re=new RegExp('#(\\d{1,9})\\b', 'g'), last=0;   // a string: lizard misreads this as a literal
  for(var m=re.exec(text); m!==null; m=re.exec(text)){
    if(m.index>last) li.appendChild(document.createTextNode(text.slice(last, m.index)));
    var a=document.createElement('a');
    a.href=repo+'/pull/'+m[1];
    a.target='_blank';
    a.rel='noopener noreferrer';
    a.setAttribute('data-no-i18n','');   // an issue number is never a catalog key
    a.textContent=m[0];
    li.appendChild(a);
    last=m.index+m[0].length;
  }
  if(last<text.length) li.appendChild(document.createTextNode(text.slice(last)));
}

// The changelog entries an update adds, as What's new will show them once it is installed: a
// category badge and the title, opening to the body. The changelog's own English, as text only.
// Returns how many it listed.
var _r20cNoteCats={Added:1, Changed:1, Fixed:1, Removed:1, Security:1};
// A RegExp string, not a literal: lizard (Codacy's complexity tool) loses its place in a regex literal.
var _r20cHexSha=new RegExp('^[0-9a-f]{7,40}$');
function renderReleaseNotes(d, repo){
  var box=document.getElementById('pu-notes'), ul=document.getElementById('pu-notes-list');
  var more=document.getElementById('pu-notes-more');
  var notes=Array.isArray(d.release_notes)?d.release_notes:[];
  ul.innerHTML='';
  notes.forEach(function(n){
    var li=document.createElement('li'), det=document.createElement('details');
    var sum=document.createElement('summary'), cat=document.createElement('span');
    var title=document.createElement('span');
    cat.className='badge wn-cat';
    // A known category is a catalog word; anything else is the file's own text.
    if(_r20cNoteCats[n.category]===1){ cat.textContent=t(n.category); }
    else { cat.textContent=String(n.category||''); cat.setAttribute('data-no-i18n',''); }
    title.textContent=String(n.title||''); title.setAttribute('data-no-i18n','');
    sum.appendChild(cat); sum.appendChild(document.createTextNode(' ')); sum.appendChild(title);
    det.appendChild(sum);
    if(n.body){
      var p=document.createElement('p'); p.className='wn-body'; p.setAttribute('data-no-i18n','');
      p.textContent=String(n.body); det.appendChild(p);
    }
    li.appendChild(det); ul.appendChild(li);
  });
  // The rest are in the changelog of the commit being offered, linked only from a vetted repo URL
  // and a sha that is hex, as the commit links are.
  var extra=Number(d.release_notes_more)||0, sha=String(d.target_sha||'');
  if(extra>0 && repo && _r20cHexSha.test(sha)){
    more.href=repo+'/blob/'+sha+'/docs/CHANGELOG.md';
    more.textContent=tf('…and {n} more in the full changelog.', {n: extra});
    more.style.display='';
  } else { more.removeAttribute('href'); more.style.display='none'; }
  box.style.display=notes.length?'':'none';
  // With entries above it, the commit list is the detail: folded. Without, it is all there is.
  document.getElementById('pu-commits').open=!notes.length;
  return notes.length;
}

// What the card last showed, so a check that could not be made puts it back (see checkPanelUpdate).
var _r20cUpdateShown=null;
function renderUpdate(d){
  var st=document.getElementById('pu-status'); if(!st) return;
  var btn=document.getElementById('pu-update-btn'); var changes=document.getElementById('pu-changes');
  var cur=document.getElementById('pu-current'); if(cur) cur.textContent=(d.current_version||'?')+(d.current_sha?' · '+d.current_sha:'');
  _r20cUpdateShown=d;
  if(d.git===false && !d.check_failed){ st.innerHTML='<i class="bi bi-info-circle"></i> '+escapeHtml(d.message||'Self-update unavailable (not a git checkout).'); btn.style.display='none'; changes.style.display='none'; return; }  // nosemgrep
  if(d.update_available) renderUpdateOffer(d, st, btn, changes);
  else renderUpToDate(d, st, btn, changes);
}
// RegExp strings, not literals, like _r20cHexSha: a repo URL of the https://host/owner/repo shape,
// and a changelog line "<short sha> <subject>".
var _r20cRepoUrl=new RegExp('^https://[a-z0-9.-]+/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$');
var _r20cChangeLine=new RegExp('^([0-9a-f]{7,40})[ \\t]+([^ \\t][\\s\\S]*|[ \\t])$');
// An update to install: the offer, the Update button, and the changes it brings.
function renderUpdateOffer(d, st, btn, changes){
  st.innerHTML='<span class="text-warning"><i class="bi bi-arrow-up-circle-fill"></i> '+tfHtml(d.behind===1
      ? 'Update available: {version} ({n} commit behind).' : 'Update available: {version} ({n} commits behind).',
      {version: {html: '<strong data-no-i18n>'+escapeHtml((d.remote_version||'?')+(d.remote_sha?' · '+d.remote_sha:''))+'</strong>'},
       n: d.behind})+'</span>';  // nosemgrep
  btn.style.display='';
  var ul=document.getElementById('pu-changes-list'); ul.innerHTML='';
  // Each changelog line is "<short sha> <subject>". Link the sha to the commit so the entry can
  // actually be read — the subject alone rarely says enough to decide whether to update.
  //
  // The href is built from two things that cannot carry markup: a sha the regex has already
  // proved is hex, and a repo URL matched against an https://host/owner/repo shape. Anything
  // else falls through to the old plain-text line rather than producing a link nobody vetted.
  var repo = (typeof d.repo_url === 'string' && _r20cRepoUrl.test(d.repo_url)) ? d.repo_url : '';
  (d.changes||[]).forEach(function(c){ ul.appendChild(puChangeItem(c, repo)); });
  changes.style.display=(renderReleaseNotes(d, repo)+(d.changes||[]).length)?'':'none';
}
// One "<short sha> <subject>" changelog line as a list item.
function puChangeItem(c, repo){
  var li=document.createElement('li');
  // The subject starts at the first character after the sha that is not a blank, or, on a line
  // of nothing but blanks after it, is the last blank - what `[ \t]+([\s\S]+)$` captured, with
  // no second run-of-anything for the blanks to be handed back and forth to.
  var m = _r20cChangeLine.exec(String(c));
  if (repo && m) {
    var a = document.createElement('a');
    a.href = repo + '/commit/' + m[1];
    a.target = '_blank';
    a.rel = 'noopener noreferrer';
    a.className = 'font-monospace';
    a.setAttribute('data-no-i18n', '');   // a sha is never a catalog key
    a.textContent = m[1];
    li.appendChild(a);
    li.appendChild(document.createTextNode(' '));
    appendSubject(li, m[2], repo);
  } else {
    li.textContent = c;
  }
  return li;
}
function renderUpToDate(d, st, btn, changes){
  // Two states and nothing else: an update to install,
  // or "You're up to date". No reason line in either: not "being verified", not "couldn't be
  // verified", not "couldn't reach the update source", not "docs, tests or tooling". Each was
  // added back after the rule was set; the server's reasons stay in the API response.
  // The release this panel runs is named by its date (current_version, YYYY.M.D) and its commit.
  st.innerHTML='<span class="text-success"><i class="bi bi-check-circle"></i> '+(d.current_sha && d.current_version
      ? tfHtml('You\'re up to date: release {version} ({sha}).', {version: d.current_version, sha: d.current_sha})
      : d.current_sha ? tfHtml('You\'re up to date ({sha}).', {sha: d.current_sha})
      : escapeHtml(t('You\'re up to date.')))+'</span>';  // nosemgrep
  btn.style.display='none'; changes.style.display='none';
}
function checkPanelUpdate(force){
  var st=document.getElementById('pu-status'); if(!st) return;
  st.innerHTML='<i class="bi bi-arrow-repeat"></i> Checking for updates…';
  fetch(MOUNT+'/api/panel/update-status'+(force?'?force=1':'')).then(function(r){return r.json();}).then(renderUpdate)
    // Not a third state ("Update check failed." was one): the card goes back to what it showed, or
    // with nothing shown yet, to "You're up to date" — what an unreachable update source reads as.
    .catch(function(){
      var cur=document.getElementById('pu-current');
      renderUpdate(_r20cUpdateShown || {git: true, update_available: false,
                                         current_version: cur ? cur.textContent : ''});
    });
}
// Render the streamed self-update log with per-line styling (steps / ok / warn / error).
function renderPuLog(lines){
  var body=document.getElementById('pu-log-body'); if(!body) return;
  var atBottom = body.scrollTop + body.clientHeight >= body.scrollHeight - 30;
  var html=(lines||[]).map(function(ln){
    var cls='text-secondary';
    if(/^\[\d+\/\d+\]/.test(ln)) cls='text-info fw-semibold';
    else if(/(?:^✓)|health check passed|update complete|rollback succeeded|is responding|now running version/i.test(ln)) cls='text-success';
    else if(/\[error\]|health check failed|rolling back|could not/i.test(ln)) cls='text-danger';
    else if(/(?:^\[!\])|warn/i.test(ln)) cls='text-warning';
    return '<div class="'+cls+'">'+(window.escapeHtml?escapeHtml(ln):ln)+'</div>';
  }).join('');
  body.innerHTML = html || '<span class="text-secondary">Starting…</span>';  // nosemgrep
  if(atBottom) body.scrollTop = body.scrollHeight;   // stay pinned to the newest line
}
// The Updates page's Update now (?update=panel, see rmUpdateFromLink): the confirmation opens only for an update the
// check still offers. An old tab or a bookmark, with the panel already up to date, shows the card's state instead.
function offerPanelUpdate(){
  fetch(MOUNT+'/api/panel/update-status').then(function(r){ return r.json(); }).then(function(d){
    renderUpdate(d);
    if(d && d.update_available === true) doPanelUpdate();
  }).catch(function(){ checkPanelUpdate(false); });
}
function doPanelUpdate(){
  confirmDialog({title:'Update the panel', icon:'arrow-up-circle', confirmClass:'btn-primary', confirmLabel:'Update now',
    bodyText:'Update the panel to the latest version now?\n\nIt will back up, pull new code, install any new dependencies, and restart — briefly unavailable (a few seconds). Live progress shows below.',
    onConfirm:function(){ _rmhStepUp(_doPanelUpdate); }});
}
function _doPanelUpdate(){
  var msg=document.getElementById('pu-msg'), btn=document.getElementById('pu-update-btn');
  var logWrap=document.getElementById('pu-log'), body=document.getElementById('pu-log-body');
  btn.disabled=true; logWrap.style.display='';
  body.innerHTML='<span class="text-secondary">Starting the updater…</span>';
  msg.innerHTML='<span class="text-secondary"><i class="bi bi-arrow-repeat"></i> Updating…</span>';
  // Remember THIS process's boot_id — the run is finished once the panel has actually
  // restarted (boot_id changed), not when the git SHA moves (that happens mid-update).
  fetch(MOUNT+'/api/panel/update-status').then(function(r){return r.json();}).then(function(before){
    var beforeBoot=(before&&before.boot_id)||'';
    fetch(MOUNT+'/api/panel/update',{method:'POST'}).then(function(r){return r.json();}).then(function(d){
      // Nothing to install (a second click, another tab already updated it): the card's "You're up to date",
      // not an error. Any other refusal, an update still being installed included, keeps its own words.
      if(!d.success && d.up_to_date){ msg.textContent=''; logWrap.style.display='none'; btn.disabled=false; checkPanelUpdate(false); return; }
      if(!d.success){ msg.innerHTML='<span class="text-danger">'+(window.escapeHtml?escapeHtml(d.message||'Update failed'):(d.message||'Update failed'))+'</span>'; btn.disabled=false; return; }  // nosemgrep
      watchPanelRestart(beforeBoot, msg, 'Update complete', before, '');
    }).catch(function(){ msg.innerHTML='<span class="text-danger">Update request failed.</span>'; btn.disabled=false; });
  }).catch(function(){ msg.innerHTML='<span class="text-danger">Couldn\'t read the current version.</span>'; btn.disabled=false; });
}

// Watch for the panel restarting after a detached update/branch-switch: stream the installer's
// step log, and finish when boot_id flips (the new process is live), then reload. Shared by the
// "Update now" and "Switch branch" flows since both back up → change code → restart.
//
// A restart is not a success. install.sh restarts the service on ROLLBACK too ("Health check
// FAILED … Rolling back", then `svc restart`), so the restored old process flips boot_id exactly
// like the new one — and a rolled-back update was announced "Update complete — reloading…", after
// which the card offered the same update again. Success is the code having MOVED: a new commit for
// an update, the target branch for a switch. (The log is a second witness only: a rollback also
// restores data/, which replaces the file the log is read from with its pre-update snapshot.)
function panelRestartOutcome(before, after, targetBranch, lines){
  var rolled = (lines||[]).some(function(ln){ return /rolled back|rolling back|update aborted|panel has been restarted on/i.test(ln); });
  if (rolled) return 'rolledback';
  if (!after || !before) return 'unknown';
  if (targetBranch) {
    if (!after.branch) return 'unknown';
    // The branch the panel follows is saved before the installer runs; this says whether the code is there.
    if (after.switch_applied === false) return 'unchanged';
    return after.branch === targetBranch ? 'moved' : 'unchanged';
  }
  if (!after.current_sha || !before.current_sha) return 'unknown';
  return after.current_sha !== before.current_sha ? 'moved' : 'unchanged';
}
// An updater that ENDED without restarting the panel. boot_id only flips on a restart, and an update
// that stops before [1/6] — the source unreachable, a pinned commit it cannot verify — or holds
// never restarts: the card used to spin for three minutes and say "Still working". The log's exit
// line says it ended (see _update_log_outcome), and the log's boot_id says the process answering is
// still the one that started it, so the panel never restarted. Returns null until both are true.
// `text` is the card's own sentence (translated like any other); `detail` is the installer's own
// words, read from its log, in a node of its own after it.
function panelUpdateEndedEarly(l, beforeBoot){
  if(!l || !l.finished || !beforeBoot || l.boot_id !== beforeBoot) return null;
  var reason = l.reason || '';
  if(l.outcome === 'failed'){
    return {cls:'text-danger', icon:'x-circle', text:'The update stopped before the panel restarted.',
            detail: reason || 'See the log above for why.'};
  }
  if(l.outcome === 'held') return {cls:'text-warning', icon:'pause-circle', text:'', detail: reason};
  if(l.outcome === 'current'){
    return {cls:'text-success', icon:'check-circle', text:'Already up to date — nothing was installed.', detail:''};
  }
  return {cls:'text-warning', icon:'question-circle',
          text:'The updater finished without restarting the panel — see the log above.', detail:''};
}
// Whatever lines of the update log a poll brought back, shown.
function rmhRenderLogLines(l){
  if(l.lines && l.lines.length) renderPuLog(l.lines);
}
// The new process is live. ONE status read, for the commit and branch it runs, handed to finish
// with the log that showed the restart.
function rmhReadRestartedStatus(msg, finish, l){
  fetch(MOUNT+'/api/panel/update-status').then(function(r){ return r.ok?r.json():null; })
    .catch(function(){ return null; })
    .then(function(s){ finish(s, l); })
    // finish itself failing must not leave "Restarting…" up for good with nothing said.
    .catch(function(){ msg.textContent='The panel restarted — reload the page to see its state.'; });
}
// The reload after a restart, to this page's address without ?update= (rmTakeUpdateParam's job, kept here too): a
// reload of ?update=panel asked to update the panel it had just updated.
function rmhReloadPage(){
  var u = new URL(location.href);
  if(!u.searchParams.has('update')){ location.reload(); return; }
  u.searchParams.delete('update');
  location.replace(u.toString());
}
// Polls ONE cheap endpoint, the update log, which also carries boot_id. It used to poll
// /api/panel/update-status as well, every 1.5 seconds for the whole run, and each of those could
// be a full status check: a `git fetch` of the very ref install.sh fetches (a lost race on that
// ref's lock aborted the update) plus anonymous GitHub requests (the hour's 60 were gone in about a
// minute and a half). The status is read ONCE now, after the restart, for the version the new
// process runs — and the server answers that without fetching while the run is still finishing.
function watchPanelRestart(beforeBoot, msg, doneLabel, before, targetBranch){
  var tries=0, restarted=false, done=false;
  var showRestarting=function(){
    if(!restarted && !done){ restarted=true; msg.innerHTML='<span class="text-warning"><i class="bi bi-arrow-repeat"></i> Restarting the panel…</span>'; }
  };
  var finish=function(s, l){
    if(l && l.lines) renderPuLog(l.lines);
    var outcome=panelRestartOutcome(before, s, targetBranch, l && l.lines);
    if(outcome==='moved'){
      msg.innerHTML='<span class="text-success"><i class="bi bi-check-circle"></i> '+tfHtml('{done} — reloading…', {done: _r14c_tr(doneLabel||'Done')})+'</span>';  // nosemgrep
      setTimeout(rmhReloadPage, 2500);
    } else if(outcome==='unknown'){
      msg.innerHTML='<span class="text-warning"><i class="bi bi-question-circle"></i> '+escapeHtml('The panel restarted, but its new version could not be read — reloading to check.')+'</span>';  // nosemgrep
      setTimeout(rmhReloadPage, 2500);
    } else {
      // Rolled back, or restarted on the code it had: the change did not apply. No reload —
      // it would wipe the log above, which is the only account of why.
      msg.innerHTML='<span class="text-danger"><i class="bi bi-x-circle"></i> '+escapeHtml('The panel restarted on its previous version, so the change did not apply — see the log above.')+'</span>';  // nosemgrep
      var ub=document.getElementById('pu-update-btn'), sb=document.getElementById('pu-branch-switch');
      if(ub) ub.disabled=false;
      if(sb) sb.disabled=false;
    }
  };
  var iv=setInterval(function(){
    tries++;
    fetch(MOUNT+'/api/panel/update-log').then(function(r){ return r.ok?r.json():null; })
      .then(function(l){
        // No answer: the panel is down between its old process and its new one.
        if(!l){ showRestarting(); return; }
        rmhRenderLogLines(l);
        var early = done ? null : panelUpdateEndedEarly(l, beforeBoot);
        if(early){
          done=true; clearInterval(iv);
          // Nodes, not markup: the detail is the installer's own text, read out of its log.
          var sp=document.createElement('span'), ic=document.createElement('i');
          sp.className=early.cls; ic.className='bi bi-'+early.icon;
          sp.appendChild(ic);
          [early.text, early.detail].forEach(function(t){
            if(!t) return;
            var part=document.createElement('span'); part.textContent=t;
            sp.appendChild(document.createTextNode(' ')); sp.appendChild(part);
          });
          msg.textContent=''; msg.appendChild(sp);
          var ub=document.getElementById('pu-update-btn'), sb=document.getElementById('pu-branch-switch');
          if(ub) ub.disabled=false;
          if(sb) sb.disabled=false;
          return;
        }
        if(!done && l.boot_id && beforeBoot && l.boot_id!==beforeBoot){
          done=true; clearInterval(iv);
          rmhReadRestartedStatus(msg, finish, l);
        }
      }).catch(showRestarting);
    // done too: a poll still in flight must not overwrite this line with a later verdict.
    if(tries>120 && !done){ done=true; clearInterval(iv); msg.innerHTML='<span class="text-warning">Still working — reload the page to check.</span>'; }
  }, 1500);
}
// Populate the branch selector with the remote branches + the currently tracked one.
function loadPanelBranches(){
  var sel=document.getElementById('pu-branch-select'), cur=document.getElementById('pu-branch-current');
  if(!sel) return;
  fetch(MOUNT+'/api/panel/branches').then(function(r){return r.json();}).then(function(d){
    // The route answers a failed listing {branches: [], current: "main", error}: its fallback
    // shape, which named "main" as the tracked branch of a panel that may be on another.
    if(!d || d.error) return;
    var branches=d.branches||[], current=d.current||'main';
    if(cur) cur.textContent=current;
    sel.innerHTML='';
    branches.forEach(function(b){
      var o=document.createElement('option'); o.value=b; o.textContent=b;
      if(b===current) o.selected=true; sel.appendChild(o);
    });
  }).catch(function(){});
}
function switchPanelBranch(){
  var sel=document.getElementById('pu-branch-select'), msg=document.getElementById('pu-branch-msg');
  var btn=document.getElementById('pu-branch-switch');
  if(!sel||!sel.value){ return; }
  var branch=sel.value;
  var logWrap=document.getElementById('pu-log'), body=document.getElementById('pu-log-body');
  confirmDialog({title:'Switch panel branch', icon:'diagram-3', confirmClass:'btn-danger', confirmLabel:'Switch branch',
    // Says which of the two it will install. main goes to its newest version that passed its
    // automated checks (the server refuses if none has); any other branch installs its newest commit
    // when that is a signed release (the server refuses otherwise) — the panel's automated-checks
    // gate does not check it — which this used to say only in passing.
    bodyText:tf('Switch the panel to branch "{branch}"?\n\nIt backs up, checks out that branch and restarts. If it fails to boot it rolls back automatically.', {branch: branch})
      +'\n\n'
      +(branch==='main'
        ? t('It installs the newest version of main that has passed its automated checks.')
        : tf('FOR TESTING: this installs the newest commit on "{branch}" if it is a signed release (if not, nothing is switched) — branches other than main are not checked by the panel\'s automated-checks gate.', {branch: branch})),
    onConfirm:function(){ _rmhStepUp(function(){
      btn.disabled=true; if(logWrap) logWrap.style.display='';
      if(body) body.innerHTML='<span class="text-secondary">Starting…</span>';
      msg.innerHTML='<span class="text-secondary"><i class="bi bi-arrow-repeat"></i> Switching…</span>';
      fetch(MOUNT+'/api/panel/update-status').then(function(r){return r.json();}).then(function(before){
        var beforeBoot=(before&&before.boot_id)||'';
        fetch(MOUNT+'/api/panel/switch-branch',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({branch:branch})})
          .then(function(r){return r.json();}).then(function(d){
            if(!d.success){ msg.innerHTML='<span class="text-danger">'+(window.escapeHtml?escapeHtml(d.message||'Switch failed'):(d.message||'Switch failed'))+'</span>'; btn.disabled=false; return; }  // nosemgrep
            watchPanelRestart(beforeBoot, msg, tf('Switched to {branch}', {branch: branch}), before, branch);
          }).catch(function(){ msg.innerHTML='<span class="text-danger">Switch request failed.</span>'; btn.disabled=false; });
      }).catch(function(){ msg.innerHTML='<span class="text-danger">Couldn\'t read the current version.</span>'; btn.disabled=false; });
    }); }});
}

// ── Diagnostics & file integrity (panel host only) ──────────────────
var DIAG_BADGE = { ok:'bg-success', warn:'bg-warning text-dark', fail:'bg-danger' };
var DIAG_ICON  = { ok:'bi-check-circle-fill text-success',
                   warn:'bi-exclamation-triangle-fill text-warning',
                   fail:'bi-x-circle-fill text-danger' };

// The diagnostics card's summary badge, from one run's counts.
function _r26c_diagBadge(d){
  var badge=document.getElementById('diag-summary');
  if(!badge) return;
  var s=d.summary||'fail';
  badge.className='badge '+(DIAG_BADGE[s]||DIAG_BADGE.fail);
  // 'all healthy' in English, for the page's translator: written already translated, it stayed
  // in that language after a live switch until diagnostics ran again.
  badge.textContent = s==='ok' ? 'all healthy' : (s==='warn' ? tf('{n} warning(s)', {n: d.warn}) : tf('{n} problem(s)', {n: d.fail}));
}
function runDiagnostics(){
  var btn=document.getElementById('diag-run-btn');
  var msg=document.getElementById('diag-msg');
  var list=document.getElementById('diag-list');
  if(btn){ btn.disabled=true; }
  if(msg){ msg.innerHTML='<span class="text-secondary"><i class="bi bi-arrow-repeat"></i> Running…</span>'; }
  fetch(MOUNT+'/api/panel/diagnostics').then(function(r){return r.json();}).then(function(d){
    // An error reply (the route's own {checks: [], fail: 1, error}, the catch-all's 500, a denial)
    // is not a run: it emptied the list, put "1 problem(s)" (or "undefined problem(s)") over
    // nothing and cleared the line that would have said why. It fails like a dropped request.
    if(!d || d.error || !Array.isArray(d.checks)) throw new Error('not a diagnostics run');
    // Build rows with textContent (file details can contain paths) — no innerHTML injection.
    list.textContent='';
    (d.checks||[]).forEach(function(c){
      var row=document.createElement('div');
      row.className='d-flex align-items-start gap-2 py-1';
      var ic=document.createElement('i');
      ic.className='bi '+(DIAG_ICON[c.level]||DIAG_ICON.warn);
      ic.style.marginTop='2px';
      var txt=document.createElement('div');
      var name=document.createElement('strong'); name.textContent=c.name+': ';
      var det=document.createElement('span'); det.className='text-secondary'; det.textContent=c.detail||'';
      txt.appendChild(name); txt.appendChild(det);
      row.appendChild(ic); row.appendChild(txt);
      list.appendChild(row);
    });
    _r26c_diagBadge(d);
    if(msg) msg.textContent='';
    loadIntegrity();  // refresh the file list + repair button
    loadDbStats();    // refresh DB size + audit row count
    loadAutoUpd();    // refresh automatic-security-updates status
  }).catch(function(){
    if(msg) msg.innerHTML='<span class="text-danger">Diagnostics failed — check the panel logs.</span>';
  }).finally(function(){ if(btn) btn.disabled=false; })
  .catch(function(){ /* failure already reported above; this only stops a throwing cleanup going unhandled */ });
}

// Each panel-only loader asks only when its card was rendered: the cards are a superadmin's, and a
// delegated host admin's page fired all four requests and got four 403s on every load.
function loadIntegrity(){
  if(!document.getElementById('diag-integrity')) return;
  fetch(MOUNT+'/api/panel/integrity').then(function(r){return r.json();}).then(function(d){
    var wrap=document.getElementById('diag-integrity');
    var clean=document.getElementById('diag-integrity-clean');
    var bad=document.getElementById('diag-integrity-bad');
    var unknown=document.getElementById('diag-integrity-unknown');
    if(!wrap) return;
    wrap.style.display='';
    var hide=function(){ clean.style.display='none'; bad.style.display='none';
                         if(unknown) unknown.style.display='none'; };
    // `verified` FIRST, before `clean`. The server sets clean:true + verified:false when it could
    // not run git at all — it refuses to claim the files are verified-clean, and reading `clean`
    // on its own put the green tick back on top of that refusal. Not a git checkout is the same
    // kind of answer: nothing was checked, so say so rather than showing nothing.
    if(!d.git || d.verified===false){
      hide();
      if(unknown){
        document.getElementById('diag-integrity-unknown-msg').textContent =
          d.message || 'File integrity could not be verified on this host.';
        unknown.style.display='';
      }
      return;
    }
    if(d.clean){ hide(); clean.style.display=''; return; }
    hide(); bad.style.display='';
    document.getElementById('diag-bad-count').textContent=d.count;
    var ul=document.getElementById('diag-bad-list'); ul.textContent='';
    (d.modified||[]).forEach(function(m){
      var li=document.createElement('li');
      var st=document.createElement('span');
      st.className = m.status==='deleted' ? 'text-danger' : 'text-warning';
      st.textContent='['+m.status+'] ';
      var p=document.createElement('span'); p.textContent=m.path;  // textContent — never innerHTML
      li.appendChild(st); li.appendChild(p);
      ul.appendChild(li);
    });
  }).catch(function(){});
}

function repairPanel(){
  confirmDialog({title:'Restore panel files', icon:'arrow-counterclockwise', confirmClass:'btn-danger', confirmLabel:'Restore files',
    bodyText:'Restore all modified/deleted panel files to their installed version? Your database, keys and config are not affected.',
    onConfirm:_repairPanel});
}
function _repairPanel(){
  var btn=document.getElementById('diag-repair-btn');
  if(btn){ btn.disabled=true; btn.innerHTML='<span class="spinner-border spinner-border-sm"></span> Restoring…'; }
  fetch(MOUNT+'/api/panel/repair',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'})
    .then(function(r){return r.json();}).then(function(d){
      var msg=document.getElementById('diag-msg');
      if(msg){
        msg.className='small';
        msg.innerHTML = d.success  // nosemgrep
          ? '<span class="text-success"><i class="bi bi-check-circle-fill"></i> '+ escapeHtml(d.message||'Restored.') +'</span>'
          : '<span class="text-danger">'+ escapeHtml(d.message||'Repair failed.') +'</span>';
      }
      loadIntegrity();
      if(d.success) runDiagnostics();
    }).catch(function(){
      var msg=document.getElementById('diag-msg');
      if(msg) msg.innerHTML='<span class="text-danger">Repair request failed.</span>';
    }).finally(function(){
      if(btn){ btn.disabled=false; btn.innerHTML='<i class="bi bi-arrow-counterclockwise"></i> Restore all from installed version'; }
    })
    .catch(function(){ /* failure already reported above; this only stops a throwing cleanup going unhandled */ });
}

// ── Database maintenance (panel host only) ──────────────────────────
function fmtBytes(b){
  if(b == null) return '—';
  if(b >= 1099511627776) return (b/1099511627776).toFixed(2)+' TB';  // NOPMD
  if(b >= 1073741824) return (b/1073741824).toFixed(1)+' GB';  // NOPMD
  if(b >= 1048576) return (b/1048576).toFixed(1)+' MB';
  if(b >= 1024) return Math.max(1, Math.round(b/1024))+' KB';
  return b+' B';
}
function loadDbStats(){
  if(!document.getElementById('diag-db-stats')) return;
  fetch(MOUNT+'/api/panel/db-stats').then(function(r){return r.json();}).then(function(d){
    var el=document.getElementById('diag-db-stats'); if(!el) return;
    if(d.error){ el.textContent='Could not read database stats.'; return; }
    el.textContent=tf('Size {size} · WAL {wal} · audit rows {rows}',
                      {size: fmtBytes(d.size), wal: fmtBytes(d.wal_size), rows: d.audit_rows==null?'?':d.audit_rows});
  }).catch(function(){});
}
function optimizeDb(){
  var btn=document.getElementById('diag-optimize-btn');
  var msg=document.getElementById('diag-db-msg');
  if(btn){ btn.disabled=true; btn.innerHTML='<span class="spinner-border spinner-border-sm"></span> Optimizing…'; }
  fetch(MOUNT+'/api/panel/optimize-db',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'})
    .then(function(r){return r.json();}).then(function(d){
      if(msg){
        msg.className='small';
        if(d.success && d.vacuumed===false){
          // VACUUM was deferred (the database was busy): say so, in the server's own words,
          // rather than "Optimized." for a compaction that did not run.
          msg.innerHTML='<span><i class="bi bi-exclamation-triangle-fill"></i> '+escapeHtml(d.message||'')+'</span>';  // nosemgrep
        } else if(d.success){
          var freed=d.freed||0;
          msg.innerHTML='<span class="text-success"><i class="bi bi-check-circle-fill"></i> '+  // nosemgrep
            (freed>0 ? tfHtml('Optimized — reclaimed {size}.', {size: fmtBytes(freed)}) : escapeHtml(t('Optimized.')))+'</span>';
        } else {
          msg.innerHTML='<span class="text-danger">'+escapeHtml(d.message||'Optimize failed.')+'</span>';  // nosemgrep
        }
      }
      loadDbStats();
    }).catch(function(){ if(msg) msg.innerHTML='<span class="text-danger">Optimize request failed.</span>'; })
    .finally(function(){ if(btn){ btn.disabled=false; btn.innerHTML='<i class="bi bi-stars"></i> Optimize database'; } })
    .catch(function(){ /* failure already reported above; this only stops a throwing cleanup going unhandled */ });
}
function checkDbHealth(){
  var btn=document.getElementById('diag-dbhealth-btn');
  var out=document.getElementById('diag-dbhealth-result');
  if(btn){ btn.disabled=true; btn.innerHTML='<span class="spinner-border spinner-border-sm"></span> Checking…'; }
  fetch(MOUNT+'/api/panel/db-health').then(function(r){return r.json();}).then(function(d){
    if(!out) return;
    var rbtn=document.getElementById('diag-db-repair-btn');
    if(d.healthy===true){
      out.innerHTML='<span class="text-success"><i class="bi bi-check-circle-fill"></i> Database is healthy — integrity check passed.</span>';
      if(rbtn) rbtn.style.display='none';
    } else if(d.healthy===false){
      out.innerHTML='<span class="text-danger"><i class="bi bi-exclamation-triangle-fill"></i> '+tfHtml('Integrity check flagged a problem: {detail}.', {detail: d.detail||''})+'</span>'+  // nosemgrep
        '<div class="text-secondary fs-r70">'+tfHtml('Click {button} — it rebuilds the readable data, or restores the last healthy backup; your data is copied aside first, never deleted. The panel briefly restarts.', {button: {html: '<strong>'+escapeHtml(t('Repair database'))+'</strong>'}})+'</div>';
      if(rbtn) rbtn.style.display='';
    } else {
      out.innerHTML='<span class="text-warning">Could not run the health check right now.</span>';
    }
  }).catch(function(){ if(out) out.innerHTML='<span class="text-danger">Health check request failed.</span>'; })
  .finally(function(){ if(btn){ btn.disabled=false; btn.innerHTML='<i class="bi bi-heart-pulse"></i> Check health'; } })
  .catch(function(){ /* failure already reported above; this only stops a throwing cleanup going unhandled */ });
}

// ── The key that encrypts stored secrets (panel host only) ──────────
function loadEncStatus(){
  var el=document.getElementById('diag-enc-status');
  if(!el) return;
  fetch(MOUNT+'/api/panel/encryption').then(function(r){return r.json();}).then(function(d){
    el.textContent=_encStatusLine(d);
    if(d.pass && d.pass.running) setTimeout(loadEncStatus, 3000);
  }).catch(function(){});
}
// The status line for the route's answer: the key, then a running pass or what the last one left.
function _encStatusLine(d){
  if(d.error) return t('Could not read the encryption key status.');
  if(!d.present) return t('No key yet: nothing has been encrypted on this panel.');
  var p=d.pass||{};
  var line=tf('{algorithm} · key {id} since {date} · older keys kept: {n}',
              {algorithm: d.algorithm||'', id: d.current||'—', n: d.retired||0,
               date: d.created ? new Date(d.created*1000).toLocaleDateString() : '—'});
  if(p.running) return line+' · '+t('re-encrypting…');
  if(p.unreadable) return line+' · '+tf('{n} stored value(s) could not be decrypted and were left as they are', {n: p.unreadable});
  return line;
}
function rotateEncKey(){
  confirmDialog({title:'Rotate encryption key', icon:'key', confirmClass:'btn-warning', confirmLabel:'Rotate',
    bodyText:'A new key will encrypt every stored secret, and the existing ones are re-encrypted under it in the background. Older keys are kept until nothing uses them, so nothing stops working meanwhile. Continue?',
    onConfirm:function(){ _rmhStepUp(_rotateEncKey); }});
}
function _rotateEncKey(){
  var btn=document.getElementById('diag-enc-rotate-btn'), msg=document.getElementById('diag-enc-msg');
  if(btn){ btn.disabled=true; btn.innerHTML='<span class="spinner-border spinner-border-sm"></span> Rotating…'; }
  fetch(MOUNT+'/api/panel/encryption/rotate',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'})
    .then(function(r){return r.json();}).then(function(d){
      if(msg){
        msg.className='small';
        msg.innerHTML = d.success  // nosemgrep
          ? '<span class="text-success"><i class="bi bi-check-circle-fill"></i> '+escapeHtml(d.message||'')+'</span>'
          : '<span class="text-danger">'+escapeHtml(d.message||t('Rotation failed.'))+'</span>';
      }
      loadEncStatus();
    }).catch(function(){ if(msg) msg.innerHTML='<span class="text-danger">Request failed.</span>'; })
    .finally(function(){ if(btn){ btn.disabled=false; btn.innerHTML='<i class="bi bi-arrow-repeat"></i> Rotate encryption key'; } })
    .catch(function(){ /* failure already reported above; this only stops a throwing cleanup going unhandled */ });
}

// Repair a flagged database on-demand: stops the panel, repairs offline, restarts (~1 min).
function repairDb(){
  confirmDialog({title:'Repair database', icon:'wrench-adjustable', confirmClass:'btn-warning', confirmLabel:'Repair & restart',
    bodyText:'The panel will stop, repair the database offline (your data is copied aside first — never deleted), then restart. This takes about a minute. Continue?',
    onConfirm:function(){
      var rb=document.getElementById('diag-db-repair-btn'), msg=document.getElementById('diag-db-msg');
      if(rb){ rb.disabled=true; rb.innerHTML='<span class="spinner-border spinner-border-sm"></span> Repairing…'; }
      fetch(MOUNT+'/api/panel/repair-db',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'})
        .then(function(r){return r.json();}).then(function(d){
          if(msg){ msg.className='small';
            msg.innerHTML = d.success  // nosemgrep
              ? '<span class="text-success"><i class="bi bi-check-circle-fill"></i> '+(window.escapeHtml?escapeHtml(d.message||'Repair started.'):(d.message||'Repair started.'))+'</span>'
              : '<span class="text-danger">'+(window.escapeHtml?escapeHtml(d.message||'Failed.'):(d.message||'Failed.'))+'</span>'; }
        }).catch(function(){ if(msg) msg.innerHTML='<span class="text-danger">Request failed.</span>'; })
        .finally(function(){ if(rb){ rb.disabled=false; rb.innerHTML='<i class="bi bi-wrench-adjustable"></i> Repair database'; } })
        .catch(function(){ /* failure already reported above; this only stops a throwing cleanup going unhandled */ });
    }});
}

// ── Automatic security updates (panel host only) ────────────────────
function loadAutoUpd(){
  if(!document.getElementById('diag-autoupd-status')) return;
  fetch(MOUNT+'/api/panel/auto-updates').then(function(r){return r.json();}).then(function(d){
    var el=document.getElementById('diag-autoupd-status');
    var btn=document.getElementById('diag-autoupd-btn');
    if(!el) return;
    if(d.error){ el.textContent='Could not check update status.'; return; }
    el.innerHTML = d.enabled  // nosemgrep
      ? '<span class="text-success"><i class="bi bi-check-circle-fill"></i> '+ escapeHtml(d.detail||'Enabled.') +'</span>'
      : '<span class="text-warning"><i class="bi bi-exclamation-triangle-fill"></i> '+ escapeHtml(d.detail||'Not enabled.') +'</span>';
    if(btn) btn.style.display = d.enabled ? 'none' : '';
  }).catch(function(){});
}
function enableAutoUpdates(){
  confirmDialog({title:'Enable automatic security updates', icon:'shield-check', confirmClass:'btn-primary', confirmLabel:'Enable',
    bodyText:'Install and enable automatic security updates (unattended-upgrades)? This changes the system update settings.',
    onConfirm:function(){ _rmhStepUp(_enableAutoUpdates); }});
}
function _enableAutoUpdates(){
  var btn=document.getElementById('diag-autoupd-btn'), msg=document.getElementById('diag-autoupd-msg');
  if(btn){ btn.disabled=true; btn.innerHTML='<span class="spinner-border spinner-border-sm"></span> Enabling…'; }
  fetch(MOUNT+'/api/panel/enable-auto-updates',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'})
    .then(function(r){return r.json();}).then(function(d){
      if(msg){
        msg.className='small';
        msg.innerHTML = d.success  // nosemgrep
          ? '<span class="text-success"><i class="bi bi-check-circle-fill"></i> '+escapeHtml(d.message||'Enabled.')+'</span>'
          : '<span class="text-danger">'+escapeHtml(d.message||'Failed.')+'</span>';
      }
      loadAutoUpd();
    }).catch(function(){ if(msg) msg.innerHTML='<span class="text-danger">Request failed.</span>'; })
    .finally(function(){ if(btn){ btn.disabled=false; btn.innerHTML='<i class="bi bi-shield-plus"></i> Enable automatic security updates'; } })
    .catch(function(){ /* failure already reported above; this only stops a throwing cleanup going unhandled */ });
}

// The security posture is this page's only: the download and the issue never carry it.
function _r24rShowPosture(text){
  var pw=document.getElementById('diag-report-posture-wrap'), pt=document.getElementById('diag-report-posture');
  if(!pw || !pt) return;
  pt.value=text||'';   // .value (not innerHTML) — nothing to inject
  pw.style.display=text ? '' : 'none';
}

// Generate a shareable debug report — show it for review, then let the admin download
// it or open a pre-filled GitHub issue (safe summary; log goes in the download).
function genDebugReport(){
  var btn=document.getElementById('diag-report-btn'), msg=document.getElementById('diag-report-msg');
  if(btn){ btn.disabled=true; btn.innerHTML='<span class="spinner-border spinner-border-sm"></span> Generating…'; }
  // 429: another report is still being built (one at a time). A fixed string, never the server's.
  fetch(MOUNT+'/api/panel/debug-report').then(function(r){
    return r.json().then(function(d){ d._busy=(r.status===429); return d; });
  }).then(function(d){
    if(d.error){
      if(msg) msg.innerHTML=d._busy
        ? '<span class="text-warning">A debug report is still being built. Try again in a minute.</span>'
        : '<span class="text-danger">Could not generate the report.</span>';
      return;
    }
    var ta=document.getElementById('diag-report-text');
    ta.value=d.report; ta.style.display='';   // .value (not innerHTML) — nothing to inject
    _r24rShowPosture(d.posture);
    var dl=document.getElementById('diag-report-dl');
    dl.href=URL.createObjectURL(new Blob([d.report],{type:'text/markdown'}));
    dl.download=d.filename; dl.style.display='';
    var gh=document.getElementById('diag-report-gh');
    // The server sizes the issue body (the prompt first, then whole summary lines) to fit a GitHub
    // new-issue URL, from the same pseudonymised summary shown here; nothing is cut in the browser.
    // encodeURIComponent throws on a lone surrogate, so a body that cannot be encoded hides the
    // link rather than failing the whole report.
    var url='';
    try { url=d.issues_url+'?labels=debug&title='+encodeURIComponent('Debug report')+'&body='+encodeURIComponent(d.issue_body||''); }
    catch(e){ url=''; }
    if(url && d.issue_body){ gh.href=url; gh.style.display=''; } else { gh.style.display='none'; }
    if(msg) msg.innerHTML='<span class="text-success">Report ready — review it below before sharing.</span>';
  }).catch(function(){ if(msg) msg.innerHTML='<span class="text-danger">Request failed.</span>'; })
    .finally(function(){ if(btn){ btn.disabled=false; btn.innerHTML='<i class="bi bi-clipboard2-data"></i> Generate debug report'; } })
    .catch(function(){ /* failure already reported above; this only stops a throwing cleanup going unhandled */ });
}

