// backups, and discovering/importing existing LinuxGSM servers
// Split out of one 86KB file; these load in order and behave as one script.
// ── Backups (panel host only) ──
function bkFmtBytes(b){ b=b||0; if(b<1024)return b+' B'; if(b<1048576)return (b/1024).toFixed(0)+' KB'; if(b<1073741824)return (b/1048576).toFixed(1)+' MB'; if(b<1099511627776)return (b/1073741824).toFixed(1)+' GB'; return (b/1099511627776).toFixed(2)+' TB'; }  // NOPMD
function bkAgo(epoch){ return window.agoText(epoch); }   // panel.js owns the formatting
function bkMsg(t,cls){ var m=document.getElementById('bk-msg'); if(m){ m.textContent=t||''; m.className='small '+(cls||'text-secondary'); } }
// Retention is TYPED now rather than chosen from a list, so two things the dropdown gave for free
// have to be done explicitly: the field has to carry the server's own bounds, and a value outside
// them has to be reported rather than silently corrected. The server clamps regardless — that is
// the safety net and it stays — but a box that accepts "100" and quietly stores 30 while saying
// "Saved" is worse than the dropdown was.
function bkApplyLimits(lim){
  if(!lim) return;
  [['bk-keep', lim.keep_days], ['fb-keep', lim.full_keep]].forEach(function(pair){
    var el=document.getElementById(pair[0]), b=pair[1];
    if(el && b){ el.min=String(b.min); el.max=String(b.max); el.title=tf('Between {min} and {max}.', {min: b.min, max: b.max}); }
  });
  window._bkLimits=lim;
}
// Write the value the server ACTUALLY stored back into the box, and say so when it differs from
// what was typed. Returns a note for the status line, or '' when the two agree.
function bkReconcile(id, saved){
  var el=document.getElementById(id);
  if(!el || saved===undefined || saved===null) return '';
  var typed=el.value.trim();
  el.value=String(saved);
  return (typed!=='' && String(saved)!==typed) ? (' — ' + tf('{typed} is out of range, kept {saved}', {typed: typed, saved: saved})) : '';
}
// The field the operator is typing in. A refresh of this card lands up to a dozen times in the two
// minutes after "Back up now" (_backupOneGame's and backupAllGames' timers), and every one rewrote
// the Keep boxes and rebuilt the per-server rows: the typed value and focus went, and a box rewritten
// while focused equals its value at focus, so no `change` fired on blur and the retention typed was
// silently not saved. Files & Config's twin card has the same guard (server_files.js, "Don't clobber
// a select the user is actively changing").
function _r29c_bkEditing(el){ return !!el && el === document.activeElement; }
// Write a stored value into a box, unless it is the one being typed in.
function _r29c_bkSetIdle(id, v){
  var el=document.getElementById(id);
  if(el && !_r29c_bkEditing(el)) el.value=String(v);
}
// The field being typed in inside `box`, or null. Typed fields only: a "Back up now" or Delete button
// inside the rows keeps focus after its click (Chrome), and holding the refresh back for that would
// freeze the very progress the click started. A <select> (the per-server interval) is the same case:
// its pick is sent on `change` at once and written back by id (setGameSchedule), and Chrome keeps
// focus on it, so counting it froze every refresh after "Back up now" until something else was
// tapped. A checkbox or radio commits on its click too.
var _r29j_bkUntyped = /^(button|submit|reset|checkbox|radio|file|range|color|image|hidden)$/;
function _r29c_bkFieldIn(box){
  var a=document.activeElement, tag=(a && a.tagName) || '';
  var typed = tag === 'TEXTAREA' || (tag === 'INPUT' && !_r29j_bkUntyped.test(String(a.type || 'text').toLowerCase()));
  return (typed && box.contains(a)) ? a : null;
}
// A reply that is not a listing: none at all, or an error body (`error`, on every one since #435).
function _r25c_bkUnread(d){ return !d || !!d.error; }
// This card's settings saves still unanswered, how many have started, and whether a re-read is owed.
// A re-read and a save are two requests nothing orders: the listing reads the stored settings and
// schedules after its SSH listings, so a quick save usually commits first, but a read served before
// the save committed redrew the old Keep/Schedule (and reset window._bkSched to it) beside
// "✓ Schedule saved". A blur sends both at once: the field's `change` save, then the held-back
// re-read (bkRenderGames). So a re-read asked for while a save is unanswered is sent once it has
// answered, and a reply from a read sent before a save started is dropped and read again. A save
// that never answers (fetch has no timeout) stops holding re-reads back after _r30c_bkSaveMs.
var _r30c_bkSaving = 0, _r30c_bkSaves = 0, _r30c_bkReread = false, _r30c_bkSaveMs = 15000;
function _r30c_bkSave(url, body){
  _r30c_bkSaving++; _r30c_bkSaves++;
  var settled = false, timer = null;
  var done = function(){
    if(settled) return;
    settled = true; _r30c_bkSaving--; clearTimeout(timer);
    if(_r30c_bkSaving === 0 && _r30c_bkReread){ _r30c_bkReread = false; loadBackups(); }
  };
  timer = setTimeout(done, _r30c_bkSaveMs);
  return fetch(url, {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(body)})
    .then(function(r){ done(); return r; }, function(e){ done(); throw e; });
}
function loadBackups(){
  if(!document.getElementById('bk-tbody')) return;   // the Backups card is a superadmin's (see loadIntegrity)
  if(_r30c_bkSaving > 0){ _r30c_bkReread = true; return; }
  var saves = _r30c_bkSaves;
  fetch(MOUNT+'/api/panel/backups').then(r=>r.json()).then(function(d){
    if(saves !== _r30c_bkSaves){ loadBackups(); return; }   // a save started meanwhile: this read may predate it
    // The route answers a failed listing 200 {error}: read on, it said "No backups yet.", "No
    // installed game servers." and ticked Daily backups on, about lists nobody had read.
    if(_r25c_bkUnread(d)) throw new Error('not a reading');
    var s=d.settings||{};
    var en=document.getElementById('bk-enabled'); if(en) en.checked = s.enabled!==false;
    // Bounds come from the server, so the number box and the clamp behind it cannot disagree.
    bkApplyLimits(d.limits);
    if(s.keep_days) _r29c_bkSetIdle('bk-keep', s.keep_days);
    bkShowEncState(s.encrypt===true, s.passphrase_short===true);
    var tb=document.getElementById('bk-tbody'); if(!tb) return;
    bkRenderList(d, tb);
    // ── Full (game server files) backup section ──
    var f=d.full||{};
    bkRenderFullSchedule(f);
    window._bkDisk=d.disk||{free:0,total:0,backup_bytes:0,est_cycle:0};
    window._bkMultiHost=!!d.multi_host;
    bkRenderDisk();
    fbSummary();
    bkRenderFullStatus(d, f);
    bkRenderAutoStatus(d);
    var fg=document.getElementById('fb-games');
    if(fg) bkRenderGames(fg, d);
  }).catch(function(){ var l=document.getElementById('bk-loading'); if(l) l.innerHTML='<span class="text-danger">Could not load backups.</span>'; });
}
// Every game server's backup block: its schedule, disk, last run and finished backups.
// Not rebuilt under a field the operator is in (a per-server Schedule or Keep): the card is read
// again once focus leaves the rows. Read again, not drawn from the listing held back: that field's
// own `change` has been sent by then, and the held listing predates it.
function bkRenderGames(fg, d){
  if(_r29c_bkFieldIn(fg)){
    fg._r29cPending = true;
    if(!fg._r29cWaits){
      fg._r29cWaits = true;
      fg.addEventListener('focusout', function(){
        // focusout fires before the next element takes focus; look where it went once it has.
        setTimeout(function(){
          if(!fg._r29cPending || _r29c_bkFieldIn(fg)) return;
          fg._r29cPending = false;
          loadBackups();
        }, 0);
      });
    }
    return;
  }
  fg._r29cPending = false;
  // Which servers' backup lists are open, so a re-read (every save, every finished backup) keeps
  // them open rather than folding the list someone is reading.
  var open = _uis_bkOpenIds(fg);
  var gh='';
  (d.games||[]).forEach(function(g){
    var rows=bkGameRows(g);
    // Each server is one block of a few lines, its finished backups folded behind a line that says
    // how many there are and how new the newest is. Open, a block with its whole table was ~320px,
    // and the list grew by that much for every server added, with no cap.
    var table = rows
      ? _uis_bkFold(g, open[g.id], '<div class="table-responsive mt-1"><table class="table table-sm align-middle mb-0 table-pin-actions fs-r80">'
        + '<thead><tr><th>Backup file</th><th>Size</th><th class="text-end">Actions</th></tr></thead>'
        + '<tbody>'+rows+'</tbody></table></div>')
      // "no backups yet" and "the host did not answer" are different facts, and only one of
      // them means nothing is protecting this server. The endpoint has reported which it is
      // since #330 (backups_unreadable, from the worker's `return sid, None`) and this page
      // read the field nowhere: every server on an unreachable host rendered "no backups yet",
      // while the SAME server's Files & Config card said the opposite. Same wording as the
      // card (panel/static/js/server_files.js), so the two pages cannot contradict each other.
      : g.backups_unreadable
        ? '<div class="small text-warning mt-1">' + escapeHtml("Couldn't read this server's backups — the host didn't answer. This is not the same as there being none.") + '</div>'
        : '<div class="small text-secondary mt-1">no backups yet</div>';
    var st=g.status, stHtml=bkGameStatus(g, st);
    // Host label disambiguates same-named servers on different machines; per-server disk is
    // that server's OWN host, so the numbers/warnings are right even with multiple hosts.
    // Each NAME is data-no-i18n on its own (a host called "Server" read "Servidor"); #fb-games is
    // not, so the fixed words around them are translated.
    var hostHtml = g.host ? ' <span class="text-secondary small">· <i class="bi bi-hdd-network"></i> <span data-no-i18n>'+escapeHtml(g.host)+'</span></span>' : '';
    var dkHtml = bkGameDisk(g);
    // Name, schedule and "Back up now" share one row where there is room for them (a desktop);
    // on a phone the schedule drops under the name and its button, as before.
    gh += '<div class="mb-2 border-bottom pb-1">'
        + '<div class="d-flex flex-wrap justify-content-between align-items-center column-gap-2">'
        + '<span class="order-0"><strong data-no-i18n>'+escapeHtml(g.name)+'</strong>'+hostHtml+'</span>'
        + '<button class="btn btn-sm btn-outline-success py-0 px-2 text-nowrap order-1 order-xl-2" '+(st&&st.running?'disabled':'')
        + '' + _da('backupOneGame', [g.id, '@self']) + '><i class="bi bi-play-circle"></i> Back up now</button>'
        + '<div class="order-2 order-xl-1 me-xl-auto">' + gameSchedule(g) + '</div>'
        + '</div>'
        + dkHtml
        + (stHtml ? '<div class="small">'+stHtml+'</div>' : '')
        + table
        + '</div>';
  });
  fg.innerHTML = (d.games||[]).length ? gh : '<span class="text-secondary">No installed game servers.</span>';  // nosemgrep
}
// The game servers whose backup list is open in `fg` right now, as {id: true}.
function _uis_bkOpenIds(fg){
  var open = {};
  fg.querySelectorAll('details[data-uis-gid][open]').forEach(function(el){ open[el.getAttribute('data-uis-gid')] = true; });
  return open;
}
// One server's finished backups behind a summary line: "2 backups, newest 1d ago". The same
// markup as panel/templates/_fold.html's fold(), so it looks and opens like every other fold.
function _uis_bkFold(g, isOpen, inner){
  var done = (g.backups||[]).filter(function(b){ return !b.in_progress; });
  var newest = done.reduce(function(a, b){ return Math.max(a, Number(b.created)||0); }, 0);
  var label = tfHtml(done.length === 1 ? '{n} backup, newest {ago}' : '{n} backups, newest {ago}',
                     {n: done.length, ago: newest ? bkAgo(newest) : '—'});
  return '<details class="uis-fold" data-uis-gid="' + Number(g.id) + '"' + (isOpen ? ' open' : '') + '>'
    + '<summary class="uis-fold-sum"><i class="bi bi-archive"></i> <span>' + label + '</span></summary>'
    + '<div class="uis-fold-body">' + inner + '</div></details>';
}
// The panel's own backups: one row each, and the table shown once it is filled.
function bkRenderList(d, tb){
  var rows='';
  (d.backups||[]).forEach(function(b){
    var when=new Date(b.created*1000).toLocaleString();
    var kind = b.kind==='daily'?'<span class="badge bg-secondary">daily</span>'
             : b.kind==='prerestore'?'<span class="badge bg-info text-dark">pre-restore</span>'
             : '<span class="badge bg-primary">manual</span>';
    // Encrypted rows are marked so a download is not mistaken for a file you can just open —
    // and so it is obvious which archives need the passphrase to restore.
    if(b.encrypted) kind += ' <i class="bi bi-shield-lock-fill text-success" title="Encrypted — needs the passphrase to restore"></i>';
    rows += '<tr>'
      + '<td title="'+escapeHtml(when)+'">'+escapeHtml(bkAgo(b.created))+'</td>'
      + '<td>'+kind+'</td>'
      + '<td>'+bkFmtBytes(b.size)+'</td>'
      + '<td class="text-end text-nowrap">'
      // The archive is panel.db PLUS secret_key and cred_key — the pair that decrypts every
      // stored SSH credential. Downloading it moves that off the 0700 data dir onto whatever
      // machine the browser is on, so the title says so rather than just "Download".
      + '<a class="btn btn-sm btn-outline-secondary py-0 px-1" href="'+MOUNT+'/api/panel/backup/download/'+encodeURIComponent(b.name)+'" title="Download — contains the database AND the encryption keys for every stored SSH credential. Keep it somewhere you would keep those keys."><i class="bi bi-download"></i></a> '
      + '<button class="btn btn-sm btn-outline-warning py-0 px-1" title="Restore"' + _da('restoreBackup', [b.name, !!b.encrypted, '@self']) + '><i class="bi bi-arrow-counterclockwise"></i></button> '
      + '<button class="btn btn-sm btn-outline-danger py-0 px-1" title="Delete"' + _da('deleteBackup', [b.name, '@self']) + '><i class="bi bi-trash"></i></button>'
      + '</td></tr>';
  });
  if(!(d.backups||[]).length) rows='<tr><td colspan="4" class="text-secondary text-center py-3">No backups yet.</td></tr>';
  tb.innerHTML=rows;  // nosemgrep
  // Restore and Download are the panel owner's only (the routes refuse anyone else): an archive
  // replaces every account, and holds the keys that sign every sign-in. Taken out after rendering,
  // so no flag reaches the markup.
  if(d.owner_tools === false){
    tb.querySelectorAll('[data-action="restoreBackup"], a[href*="/api/panel/backup/download/"]')
      .forEach(function(el){ el.remove(); });
  }
  document.getElementById('bk-loading').style.display='none';
  document.getElementById('bk-table-wrap').style.display='';
}

// The game-server backup schedule controls, from the payload's `full` settings.
function bkRenderFullSchedule(f){
  var autoOn=(f.interval_days||0)>0;
  var fen=document.getElementById('fb-auto-enabled'); if(fen) fen.checked=autoOn;
  var fi=document.getElementById('fb-interval');
  if(fi && !_r29c_bkEditing(fi)){ _r20cIntervalOption(fi, autoOn?f.interval_days:7); fi.disabled=!autoOn; }
  _r29c_bkSetIdle('fb-keep', f.keep||2);
}
// Select a stored interval, adding an <option> for it when the list has none (the API takes 0-365;
// the list offers 1, 7, 14 and 30). Assigned a value no <option> carries, the select had NO
// selection and read '' — so the next save of anything on the card (Keep per server) posted
// parseInt('')||7 and silently moved a 3-day schedule to weekly. As _bkShow does in Files & Config.
function _r20cIntervalOption(sel, days){
  var v=String(days), has=false;
  for(var i=0;i<sel.options.length;i++){ if(sel.options[i].value===v){ has=true; break; } }
  if(!has){
    var o=document.createElement('option'); o.value=v; o.textContent=tf('{n} days', {n: Number(days)});
    // A filled template matches no catalog key, so the walk cannot redo it: setLang fills it again.
    o.setAttribute('data-i18n-text', '{n} days'); o.setAttribute('data-i18n-vars', JSON.stringify({n: Number(days)}));
    sel.appendChild(o);
  }
  sel.value=v;
}
// The free-disk line over the game backups, from window._bkDisk / window._bkMultiHost.
function bkRenderDisk(){
  var fdk=document.getElementById('fb-disk');
  if(fdk){
    var dk=window._bkDisk;
    if(window._bkMultiHost){
      // Servers span multiple hosts — a single disk figure would be misleading, so show
      // each server's own host disk on its row below instead.
      fdk.innerHTML='<i class="bi bi-hdd"></i> Your servers are on more than one host — free disk is shown per server below.';
    } else if(dk.total>0){
      var pct=Math.round((dk.total-dk.free)/dk.total*100);
      fdk.innerHTML='<i class="bi bi-hdd"></i> '+tfHtml('Disk: {free} free of {total} ({pct}% used). Game backups currently use {used}.',  // nosemgrep
        {free: {html: '<strong>'+escapeHtml(bkFmtBytes(dk.free))+'</strong>'}, total: bkFmtBytes(dk.total), pct: pct,
         used: bkFmtBytes(dk.backup_bytes||0)});
    } else { fdk.textContent=''; }
  }
}
// A status line as a fixed label (translated by the catalog walker, so it is its own node) and a
// value that is per-request text (an age, a summary naming servers), kept out of the walker.
function bkStatusText(el, label, value){ bkStatusParts(el, [[label, value]]); }
// The same for several label/value pairs in one line, ' · ' between them.
function bkStatusParts(el, parts){
  el.textContent='';
  parts.forEach(function(p, i){
    if(i) el.appendChild(document.createTextNode(' · '));
    var a=document.createElement('span'); a.textContent=p[0]; el.appendChild(a);
    if(p[1]){
      el.appendChild(document.createTextNode(' '));
      var b=document.createElement('span'); b.setAttribute('data-no-i18n',''); b.textContent=p[1];
      el.appendChild(b);
    }
  });
}
// "Back up game servers now" and the line under it. full.last/summary are that BUTTON's: it is
// their only writer. The line sat in the Automatic-backups row and read "Never run" beside a
// schedule that had run every week (or "Last: 1d ago" beside one that was weeks overdue), so it
// sits with its button now and says whose it is. The schedule's own line is bkRenderAutoStatus.
function bkRenderFullStatus(d, f){
  var fnow=document.getElementById('fb-now'); if(fnow) fnow.disabled = !!d.full_running;
  var fs=document.getElementById('fb-status');
  if(!fs) return;
  // full_running is the shared backup lock: ANY backup holds it, not only this button's.
  if(d.full_running) bkStatusText(fs, 'A backup is running now…', '');
  else if(f.last) bkStatusText(fs, 'Last “Back up game servers now”:', bkAgo(f.last)+(f.summary?' — '+f.summary:''));
  else bkStatusText(fs, '“Back up game servers now” has never been run.', '');
}
// The automatic schedule's line, beside its controls: the newest scheduled backup on the audit
// log (d.scheduled), which the route reads rather than the servers' clocks — a clock also moves
// when it is first started, on a manual backup and on a failure. The rows are every server's, so
// when the newest failed, the newest that worked (ok_at) is said first: one host failing every
// hour read as "Last automatic backup failed" over the others' backups of the night before.
function bkRenderAutoStatus(d){
  var as=document.getElementById('fb-auto-status');
  if(!as) return;
  var s=d.scheduled;
  if(!s || !s.at) bkStatusText(as, 'No automatic backup has run yet.', '');
  else if(s.ok) bkStatusText(as, 'Last automatic backup:', bkAgo(s.at));
  else if(s.ok_at) bkStatusParts(as, [['Last automatic backup:', bkAgo(s.ok_at)],
                                     ['The newest attempt failed:', bkAgo(s.at)]]);
  else bkStatusText(as, 'Last automatic backup failed:', bkAgo(s.at));
}
// One game server's finished backups as table rows ('' when it has none).
function bkGameRows(g){
  return (g.backups||[])
    // Skip a backup that's still being written — show it only once it's finished.
    .filter(function(b){ return !b.in_progress; })
    .map(function(b){
    return '<tr>'
      + '<td><div class="ff-mono fs-r72 wb-all" data-no-i18n>'+escapeHtml(b.name)+'</div>'
      +   '<div class="text-secondary fs-r68">'+escapeHtml(bkAgo(b.created))+'</div></td>'
      + '<td>'+bkFmtBytes(b.size)+'</td>'
      + '<td class="text-end text-nowrap">'
      + '<a class="btn btn-sm btn-outline-secondary py-0 px-1" href="'+MOUNT+'/backup/game/'+g.id+'/download?name='+encodeURIComponent(b.name)+'" title="Download backup"><i class="bi bi-download"></i></a> '
      + '<button class="btn btn-sm btn-outline-danger py-0 px-1" data-gid="'+g.id+'" data-name="'+escapeHtml(b.name)+'"' + _da('deleteGameBackup', ['@self']) + ' title="Delete backup"><i class="bi bi-trash"></i></button> '
      + '<button class="btn btn-sm btn-outline-warning py-0 px-1" data-gid="'+g.id+'" data-name="'+escapeHtml(b.name)+'" data-server="'+escapeHtml(g.name||'')+'"' + _da('restoreGameBackup', ['@self']) + ' title="Restore"><i class="bi bi-arrow-counterclockwise"></i></button>'
      + '</td></tr>';
  }).join('');
}
// A skipped backup's status. Skipped because players were connected: a one-click force. Held by
// LinuxGSM (stoponlyifnoplayers, code lgsm_postponed): it runs it once the server is empty, and a
// forced run would only be postponed by LinuxGSM again, so none is offered.
function bkBusyHtml(g, st){
  if(st.code==='lgsm_postponed'){
    return ' <span class="text-warning"><i class="bi bi-hourglass-split"></i> '+escapeHtml(st.msg||'postponed by LinuxGSM')+'</span>';
  }
  return ' <span class="text-warning"><i class="bi bi-people-fill"></i> '+escapeHtml(st.msg||'players online — skipped')+'</span>'
    +' <button class="btn btn-sm btn-outline-warning py-0 px-1 ms-1"' + _da('backupOneGame', [g.id, '@self', true]) + '>Back up anyway</button>';
}
// The last backup run's outcome for one game server ('' when there is none to report).
function bkGameStatus(g, st){
  var stHtml='';
  if(st){
    if(st.running){ stHtml=' <span class="text-secondary"><i class="bi bi-arrow-repeat"></i> backing up…</span>'; }
    else if(st.busy){ stHtml=bkBusyHtml(g, st); }
    else if(st.ok===true){ stHtml=' <span class="text-success">✓ '+escapeHtml(st.msg||'backed up')+'</span>'; }
    else if(st.ok===false){ stHtml=' <span class="text-danger">✗ '+escapeHtml(st.msg||'failed')+'</span>'; }
  }
  return stHtml;
}
// One game server's own host disk, and whether its kept backups would fit ('' when unknown).
function bkGameDisk(g){
  var dkHtml = '';
  if(g.disk && g.disk.total>0){
    dkHtml = '<div class="small text-secondary"><i class="bi bi-hdd"></i> '+tfHtml('{host}: {free} free', {host: {html: '<span data-no-i18n>'+escapeHtml(g.host||'host')+'</span>'}, free: bkFmtBytes(g.disk.free)});
    var eb=g.est_backup||0, keep=(g.schedule&&g.schedule.keep)||2;
    if(eb>0){
      var proj=eb*keep;
      if(proj>g.disk.free) dkHtml += ' <span class="text-danger">'+tfHtml('— ~{size} needed for {n} backups, not enough space!', {size: bkFmtBytes(proj), n: keep})+'</span>';
      else if(proj>g.disk.free*0.5) dkHtml += ' <span class="text-warning">'+tfHtml('— ~{size} for {n} backups (over half free)', {size: bkFmtBytes(proj), n: keep})+'</span>';
    }
    dkHtml += '</div>';
  }
  return dkHtml;
}
// Upload a panel backup (window.backupUpload): checked as a restore checks it, then listed.
function uploadPanelBackup(){ var f=document.getElementById('bk-upload-file'); if(f){ f.value=''; f.click(); } }
function uploadPanelBackupPicked(el){
  var file = el && el.files && el.files[0];
  if(!file) return;
  var btn=document.getElementById('bk-upload'); if(btn) btn.disabled=true;
  window.backupUpload(file, MOUNT+'/api/panel/backup/upload', function(sent, total){
    bkMsg(tf('Uploading {name}: {pct}%', {name: file.name, pct: total ? Math.floor(sent*100/total) : 100}), 'text-secondary');
  }).then(function(d){
    bkMsg((d.success?'✓ ':'✗ ')+(d.message||(d.success?tf('Uploaded'):tf('Upload failed'))), d.success?'text-success':'text-danger');
    if(btn) btn.disabled=false; loadBackups();
  }).catch(function(){ bkMsg('✗ '+tf('Upload failed'),'text-danger'); if(btn) btn.disabled=false; });
}

function createBackup(btn){
  if(btn){ btn.disabled=true; }
  bkMsg('Creating backup…','text-secondary');
  fetch(MOUNT+'/api/panel/backup',{method:'POST'}).then(r=>r.json()).then(function(d){
    bkMsg((d.success?'✓ ':'✗ ')+(d.message||''), d.success?'text-success':'text-danger');
    if(btn) btn.disabled=false; loadBackups();
  }).catch(function(){ bkMsg('✗ Backup failed','text-danger'); if(btn) btn.disabled=false; });
}
function onFbAutoToggle(){
  var on=document.getElementById('fb-auto-enabled').checked;
  var fi=document.getElementById('fb-interval'); if(fi) fi.disabled=!on;
  saveBackupSettings();
}
// The summary under "Automatic game backups": the schedule, what is kept, and whether it fits.
// Split into the pieces below so each stays small; the text and markup are the summary's own.
function fbSummary(){
  var el=document.getElementById('fb-summary'); if(!el) return;
  var on=document.getElementById('fb-auto-enabled').checked;
  var keep=Number.parseInt(document.getElementById('fb-keep').value,10)||1;
  if(!on){ el.innerHTML=fbOffLine(keep); return; }  // nosemgrep
  var days=Number.parseInt(document.getElementById('fb-interval').value,10)||7;
  var dk=fbDiskReading(keep);
  var parts=[fbScheduleLine(days, keep, dk)];
  fbNoteLines(parts, days, keep, dk);
  el.innerHTML=parts.join('<br>');  // nosemgrep
}
function fbFmtBytes(b){ return (typeof bkFmtBytes==='function')?bkFmtBytes(b):(b+' B'); }
// Whole sentences with the number put in after translation (tfHtml): built from pieces around
// the count and the bold words, every one was English on a translated page.
function fbOffLine(keep){
  return '<i class="bi bi-info-circle"></i> '+(keep===1
    ? tfHtml('Automatic backups are off — nothing runs on a schedule. Use “Back up game servers now” for a one-off; only the latest backup per server is kept.')
    : tfHtml('Automatic backups are off — nothing runs on a schedule. Use “Back up game servers now” for a one-off; the {n} most recent backups per server are kept.', {n: keep}));
}
// The last disk reading: one full backup run of all servers (cycle), the free space, the rough
// space the retained backups will occupy (projected), and whether the servers span hosts.
function fbDiskReading(keep){
  var dk=window._bkDisk||{free:0,est_cycle:0};
  var cycle=dk.est_cycle||0;
  return {cycle: cycle, free: dk.free||0, projected: cycle*keep, multi: !!window._bkMultiHost};
}
// Any other stored interval says its number: it read "once a month" for every 3 days.
var _fbEvery={1: 'By default, each server is backed up every day.', 7: 'By default, each server is backed up once a week.',
              14: 'By default, each server is backed up once every 2 weeks.', 30: 'By default, each server is backed up once a month.'};
function fbScheduleLine(days, keep, dk){
  var every=_fbEvery[days]||'By default, each server is backed up every {n} days.';
  var s='<i class="bi bi-info-circle"></i> '+tfHtml(every, {n: days})+' '
    +(keep===1 ? tfHtml('The newest backup is kept per server; older ones are deleted automatically.')
               : tfHtml('The {n} newest backups are kept per server; older ones are deleted automatically.', {n: {html: '<strong>'+escapeHtml(String(keep))+'</strong>'}}))
    +' '+tfHtml('(Override per server below.)');
  if(dk.cycle>0 && !dk.multi){ s+=' '+fbSizeText(dk); }
  return s;
}
function fbSizeText(dk){
  var size={html: '<strong>'+escapeHtml(fbFmtBytes(dk.projected))+'</strong>'};
  return dk.free>0
    ? tfHtml('At the current size that\'s up to {size} of backups ({free} free now).', {size: size, free: fbFmtBytes(dk.free)})
    : tfHtml('At the current size that\'s up to {size} of backups.', {size: size});
}
function fbNoteLines(parts, days, keep, dk){
  if(days===1){
    parts.push('<span class="text-warning"><i class="bi bi-exclamation-triangle"></i> Daily full backups of game files eat disk fast — keep a low “keep” count unless you have lots of free space.</span>');
  }
  if(dk.multi){
    parts.push('<span class="text-secondary"><i class="bi bi-hdd-network"></i> Disk usage is shown per server below (they\'re on different hosts).</span>');
  }
  if(dk.cycle>0 && dk.free>0 && !dk.multi){
    fbSpaceLines(parts, keep, dk);
  } else if(dk.cycle===0){
    parts.push('<span class="text-secondary">Run a backup once and this will estimate the space each cycle uses and recommend a safe “keep”.</span>');
  }
}
function fbSpaceLines(parts, keep, dk){
  if(dk.projected>dk.free){
    parts.push('<span class="text-danger"><i class="bi bi-exclamation-octagon"></i> '+tfHtml('This needs more than your free disk ({free}) — backups will fail once it fills up.', {free: fbFmtBytes(dk.free)})+'</span>');
  } else if(dk.projected>dk.free*0.5){
    parts.push('<span class="text-warning"><i class="bi bi-exclamation-triangle"></i> This would use over half your free disk.</span>');
  }
  var recKeep=Math.max(1, Math.floor(dk.free*0.4/dk.cycle));
  if(recKeep<keep){
    parts.push('<span class="text-secondary"><i class="bi bi-lightbulb"></i> '+tfHtml('Recommended: keep ≤ {n} at ~{size} per run (leaves comfortable headroom).', {n: {html: '<strong>'+escapeHtml(String(recKeep))+'</strong>'}, size: fbFmtBytes(dk.cycle)})+'</span>');
  }
}
// The backup settings, a panel backup's delete and restore, and a game server's restore ask a sign-in
// past the confirmation window for the password again (account_guard.step_up_required): asked here in
// a dialog first (_bkStepUp, below), so nothing typed is lost to the confirm page. Where the route does
// not ask, the dialog never shows and the change goes straight through.
// A switch or box has already changed when this runs: a cancelled dialog reads the stored settings
// back, so the card never shows a change that was not saved.
function saveBackupSettings(){ _bkStepUp(_saveBackupSettingsNow, function(){ loadBackups(); }); }
function _saveBackupSettingsNow(){
  var enabled=document.getElementById('bk-enabled').checked;
  // An EMPTY or non-numeric box must not be sent as NaN — JSON.stringify turns that into null,
  // which the server reads as "don't change this field". That is the right outcome (the value on
  // disk is left alone) and the box is refilled from the response, so a cleared field visibly
  // snaps back to what is actually stored instead of appearing to have saved a blank.
  var keep=Number.parseInt(document.getElementById('bk-keep').value,10);
  if(Number.isNaN(keep)) keep=null;
  // Automatic game backups off → send interval 0 (disabled); on → the chosen interval.
  var autoOn=document.getElementById('fb-auto-enabled').checked;
  var fi=autoOn ? (Number.parseInt(document.getElementById('fb-interval').value,10)||7) : 0;
  var fk=Number.parseInt(document.getElementById('fb-keep').value,10);
  if(Number.isNaN(fk)) fk=null;
  fbSummary();
  _r30c_bkSave(MOUNT+'/api/panel/backup/settings', {enabled:enabled,keep_days:keep,full_interval_days:fi,full_keep:fk})
    .then(r=>r.json()).then(function(d){
      // A refusal or an error reply carries no `settings`: it said "✓ Saved" about nothing saved.
      if(!d || d.success!==true){ bkMsg((d && d.message) ? '✗ '+d.message : '✗ Could not save','text-danger'); return; }
      var note = bkReconcile('bk-keep', (d.settings||{}).keep_days)
               + bkReconcile('fb-keep', (d.full||{}).keep);
      bkMsg(t('✓ Saved')+note, note?'text-warning':'text-success');
      fbSummary();   // the disk projection is a function of "keep" — recompute from the SAVED value
      bkRefreshDefaultNotes(d.full);   // ...and so is every row that inherits it
    }).catch(function(){ bkMsg('✗ Could not save','text-danger'); });
}
function runFullBackup(btn){
  // First check who's online — if any server has players, ask before disconnecting them.
  if(btn){ btn.disabled=true; }
  bkMsg('Checking for players…','text-secondary');
  fetch(MOUNT+'/api/panel/backup/full/precheck').then(r=>r.json()).then(function(d){
    if(btn) btn.disabled=false;
    // An error reply has no `busy`: read as nobody online, it skipped the players warning.
    if(!d || !Array.isArray(d.busy)) throw new Error('not a reading');
    var busy=d.busy;
    if(!busy.length){
      bkMsg('','');
      confirmDialog({title:'Back up all servers', icon:'archive', confirmClass:'btn-primary', confirmLabel:'Back up all',
        bodyText:'Back up all installed game servers now?\n\nThis runs LinuxGSM\'s backup on each server — any that are running will be briefly STOPPED and restarted for their backup (a short outage each). It can take a while and use disk space.',
        onConfirm:function(){ fbStart(''); }});
      return;
    }
    fbPlayersDialog(busy);
  }).catch(function(){ if(btn) btn.disabled=false; bkMsg('✗ Could not check players','text-danger'); });
}
function fbStart(mode){
  bkMsg('Starting full backup…','text-secondary');
  fetch(MOUNT+'/api/panel/backup/full',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({mode:mode})})
    .then(r=>r.json()).then(function(d){
      bkMsg((d.success?'✓ ':'✗ ')+(d.message||''), d.success?'text-success':'text-danger');
      [4000,15000,45000,90000,150000].forEach(function(ms){ setTimeout(loadBackups, ms); });   // refresh as it runs
    }).catch(function(){ bkMsg('✗ Could not start','text-danger'); });
}
// Built node by node, like server_actions.js's restart dialog and for the same reason: as one
// innerHTML string the counts and server names were spliced into the prose, so no catalog key could
// match it and the whole dialog stayed English. Counts and names sit in data-no-i18n elements.
function fbPlayersDialog(busy){
  var total=busy.reduce(function(s,b){return s+(b.players||0);},0);
  function el(tag, cls, text){ var e=document.createElement(tag); if(cls) e.className=cls; if(text!=null) e.textContent=text; return e; }
  function data(tag, text){ var e=el(tag, null, text); e.setAttribute('data-no-i18n',''); return e; }
  var ov=document.createElement('div');
  ov.className='sv-overlay';
  var card=el('div','card sv-card-540');
  var head=el('div','card-header'); head.appendChild(el('i','bi bi-people-fill')); head.appendChild(document.createTextNode(' '));
  head.appendChild(el('span', null, _discT('Players are online'))); card.appendChild(head);
  var body=el('div','card-body');
  var who=el('p','mb-2');
  // One whole sentence per count, the counts and the list as values — see server_actions.js's.
  var sentence = total===1 ? (busy.length===1 ? '{n} player is connected to {count} server: {list}.' : '{n} player is connected to {count} servers: {list}.')
                           : (busy.length===1 ? '{n} players are connected to {count} server: {list}.' : '{n} players are connected to {count} servers: {list}.');
  tfNodes(sentence, {n: data('strong', String(total)), count: data('strong', String(busy.length)),
                     list: data('span', busy.map(function(b){ return b.name+' ('+b.players+')'; }).join(', '))})
    .forEach(function(node){ who.appendChild(node); });
  body.appendChild(who);
  body.appendChild(el('p','small text-secondary mb-3', _discT('A backup briefly stops each server — this is about the busy ones.')));
  var btns=el('div','d-flex flex-column gap-2');
  function button(id, cls, icon, label){
    var b=el('button', cls); b.id=id;
    if(icon){ b.appendChild(el('i','bi bi-'+icon)); b.appendChild(document.createTextNode(' ')); }
    b.appendChild(el('span', null, label)); btns.appendChild(b); return b;
  }
  var now=button('fbd-now','btn btn-warning','play-circle', _discT('Back up now and disconnect them'));
  var wait=button('fbd-wait','btn btn-success','hourglass-split', _discT("Wait until they're empty, then back up"));
  var cancel=button('fbd-cancel','btn btn-outline-secondary',null, _discT('Cancel'));
  body.appendChild(btns); card.appendChild(body); ov.appendChild(card);
  document.body.appendChild(ov);
  function stop(){ close(); bkMsg('',''); }
  var close=window.dialogShell(ov, stop, cancel);
  now.onclick=function(){ close(); fbStart('now'); };
  wait.onclick=function(){ close(); fbStart('wait'); };
  cancel.onclick=stop;
  ov.addEventListener('click',function(e){ if(e.target===ov) stop(); });
}
function backupOneGame(id,btn,force){
  var msg = force
    ? 'Back up NOW and disconnect the players who are currently on?\n\nThe server will be briefly STOPPED and restarted for the backup — anyone playing will be kicked.'
    : 'Back up this game server now?\n\nLinuxGSM archives its files into ~/lgsm/backup. If players are on, the backup will WAIT (it won\'t kick them). If the server is empty it will be briefly STOPPED and restarted for the backup, and the archive can be large.';
  confirmDialog({title:'Back up game server', icon:'archive', confirmClass: force?'btn-warning':'btn-primary', confirmLabel:'Back up',
    bodyText: msg, onConfirm:function(){ _backupOneGame(id, btn, force); }});
}
function _backupOneGame(id,btn,force){
  // Immediate feedback right where the user clicked: spinner on the button.
  var orig = btn ? btn.innerHTML : '';
  if(btn){ btn.disabled=true; btn.innerHTML='<span class="spinner-border spinner-border-sm"></span> Backing up…'; }
  function resetBtn(){ if(btn){ btn.disabled=false; btn.innerHTML=orig || '<i class="bi bi-play-circle"></i> Back up now'; } }  // nosemgrep
  if(window.toast) toast('Starting backup…','info');
  bkMsg('Starting backup…','text-secondary');
  fetch(MOUNT+'/api/panel/backup/game/'+id,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({force:!!force})}).then(r=>r.json()).then(function(d){  // nosemgrep
    bkMsg((d.success?'✓ ':'✗ ')+(d.message||''), d.success?'text-success':'text-danger');
    // Floating toast so the result is visible even when scrolled down to this server's row.
    if(window.toast) toast((d.success?'✓ ':'✗ ')+(d.message||(d.success?'Backup started':'Could not start backup')), d.success?'success':'danger');
    if(!d.success){ resetBtn(); return; }
    // Refresh soon (so the row's "backing up…" status appears), then keep checking as it runs.
    [600,3000,8000,20000,40000,70000,120000].forEach(function(ms){ setTimeout(loadBackups, ms); });
  }).catch(function(){ bkMsg('✗ Could not start','text-danger'); if(window.toast) toast('✗ Could not start backup — connection error','danger'); resetBtn(); });
}
// Markup, not text: every caller writes it with innerHTML, so it is built with tfHtml, which escapes
// the translated sentence and every value. tf() is safe today only because each value is a number
// or a catalog string; one that ever became text would have been markup.
function schedNote(sc){
  var iv=sc.interval_days, kp=sc.keep;
  var custom=sc.interval_set||sc.keep_set;
  if(iv<=0) return tfHtml(custom ? 'Custom — no automatic backups.' : 'Using default — no automatic backups.');
  var every=(iv===1?t('daily'):(iv===7?t('weekly'):(iv===14?t('every 2 weeks'):(iv===30?t('monthly'):tf('every {n} days', {n: iv})))));
  var next='';
  if(sc.last){ var d=Math.round((sc.last+iv*86400-Date.now()/1000)/86400); next=d<=0?t('due now'):tf('in ~{n}d', {n: d}); }
  return tfHtml(custom ? (next ? 'Custom — {every}, keep {n} · next {next}.' : 'Custom — {every}, keep {n}.')
                   : (next ? 'Using default — {every}, keep {n} · next {next}.' : 'Using default — {every}, keep {n}.'),
            {every: every, n: kp, next: next});
}
function gameSchedule(g){
  var sc=g.schedule||{interval_days:0,keep:2,interval_set:false,keep_set:false,last:0};
  // Kept so a change to the GLOBAL default can re-render the rows that inherit it. Without this
  // they keep showing the old number until the page is reloaded, so the screen contradicts itself:
  // "Keep per server 4" above, "Using default — weekly, keep 3" on every row below. Re-rendering
  // from the stored schedule costs nothing; reloading the list would be one SSH per server.
  (window._bkSched || (window._bkSched = {}))[g.id] = sc;
  var ivVal=sc.interval_set?String(sc.interval_days):'default';
  // `named`: the attributes setLang fills a template label from again (as _r20cIntervalOption).
  function opt(v,label,cur,named){ return '<option value="'+v+'"'+(String(v)===cur?' selected':'')+(named||'')+'>'+label+'</option>'; }
  // The same choices Files & Config offers, '3' included, plus one for any other stored interval
  // (the API accepts 0-365). A value with no <option> left the select showing its FIRST entry —
  // "Default" — beside a note saying "Custom — every 3 days", and the next save posted that.
  var ivOpts=[['default','Default'],['0','Off'],['1','Daily'],['3','Every 3 days'],['7','Weekly'],
              ['14','Every 2 weeks'],['30','Monthly']];
  // Its label is a filled template, which a live language switch cannot map back to a key, so it
  // names the template and its value for setLang to fill again ("Cada 5 días" on an English page).
  var ivN={n: Number(sc.interval_days)};
  if(!ivOpts.some(function(o){ return o[0]===ivVal; })) ivOpts.push([ivVal, escapeHtml(tf('Every {n} days', ivN)),
    ' data-i18n-text="Every {n} days" data-i18n-vars="'+escapeHtml(JSON.stringify(ivN))+'"']);
  var ivSel='<select class="form-select form-select-sm py-0 w-auto" id="gsi-'+g.id+'"' + _da('setGameSchedule', [g.id], 'change') + '>'
    +ivOpts.map(function(o){ return opt(escapeHtml(o[0]), o[1], ivVal, o[2]); }).join('')+'</select>';
  // Typed, not picked — the same change as the two global boxes above. A <select> could carry a
  // labelled "Default" option; a number box says it by being EMPTY, so the placeholder has to
  // carry that meaning and the endpoint has to read "" as "inherit".
  var kpLim=(window._bkLimits&&window._bkLimits.full_keep)||{min:1,max:30};
  var kpSel='<input type="number" class="form-control form-control-sm py-0 d-inline-block w-r55"'
    +' min="'+kpLim.min+'" max="'+kpLim.max+'" step="1" inputmode="numeric"'
    +' placeholder="Default" title="'+tfHtml('Blank = use the default above. Between {min} and {max}.', {min: kpLim.min, max: kpLim.max})+'"'
    +' value="'+(sc.keep_set?escapeHtml(String(sc.keep)):'')+'" id="gsk-'+g.id+'"'
    + _da('setGameSchedule', [g.id], 'change') + '>';
  return '<div class="d-flex align-items-center gap-2 flex-wrap small my-1">'
    +'<span class="text-secondary"><i class="bi bi-calendar-event"></i> Schedule:</span>'+ivSel
    +'<span class="text-secondary">Keep</span>'+kpSel
    +'<span class="text-secondary" id="gsn-'+g.id+'">'+schedNote(sc)+'</span></div>';
}
// Re-render the note on every row that INHERITS the global schedule, after that global changed.
// A row with its own override is left alone — its note is already correct.
function bkRefreshDefaultNotes(full){
  if(!full || !window._bkSched) return;
  Object.keys(window._bkSched).forEach(function(id){
    var sc=window._bkSched[id];
    if(sc.interval_set && sc.keep_set) return;
    if(!sc.interval_set) sc.interval_days=full.interval_days;
    if(!sc.keep_set) sc.keep=full.keep;
    var n=document.getElementById('gsn-'+id);
    if(n) n.innerHTML=schedNote(sc);  // nosemgrep — schedNote composes from numbers, not user text
  });
}
function setGameSchedule(id){
  var kpEl=document.getElementById('gsk-'+id);
  // A number box reads "" for text it cannot parse ("7d", "-", "e"), and "" is the route's
  // "inherit the default": the override was cleared and the page said "Schedule saved". Only the
  // page can tell the two apart, so an unparseable box is refused here.
  if(kpEl.validity && kpEl.validity.badInput){ bkMsg('Enter a whole number, or leave it empty.','text-danger'); return; }
  var iv=document.getElementById('gsi-'+id).value, kp=kpEl.value.trim();   // "" = inherit the default
  // Only the field that CHANGED from what is stored. The select and the box both fire this, and
  // the route leaves an absent field alone; posting both meant a change to one re-sent the other
  // as whatever it happened to read, which for an interval the list had no option for was
  // "Default" — clearing the override the note beside it said was in force.
  var cur=(window._bkSched||{})[id]||{};
  var body={};
  if(iv!=='' && iv!==(cur.interval_set?String(cur.interval_days):'default')) body.interval=iv;
  if(kp!==(cur.keep_set?String(cur.keep):'')) body.keep=kp;
  if(!Object.keys(body).length) return;
  bkMsg('Saving schedule…','text-secondary');
  _r30c_bkSave(MOUNT+'/api/panel/backup/game/'+id+'/schedule', body)
    .then(r=>r.json()).then(function(d){
      if(d.success&&d.schedule){
        if(window._bkSched) window._bkSched[id]=d.schedule;
        var n=document.getElementById('gsn-'+id); if(n) n.innerHTML=schedNote(d.schedule);  // nosemgrep
        // Show what was really stored. A typed number outside the bounds is clamped server-side, and
        // an override that was cleared has to empty the box rather than leave the old text sitting
        // in it looking like it still applies.
        var saved=d.schedule.keep_set?String(d.schedule.keep):'';
        var note=(kp!=='' && d.schedule.keep_set && saved!==kp) ? (' — '+tf('{typed} is out of range, kept {saved}', {typed: kp, saved: saved})) : '';
        // By id, not the element captured above: the row is redrawn when focus leaves it after a
        // refresh was held back (bkRenderGames), from a read that may have raced this save.
        var kpNow=document.getElementById('gsk-'+id)||kpEl;
        kpNow.value=saved;
        var ivNow=document.getElementById('gsi-'+id);
        if(ivNow) _r20cIntervalOption(ivNow, d.schedule.interval_set?d.schedule.interval_days:'default');
        bkMsg(t('✓ Schedule saved')+note, note?'text-warning':'text-success');
      } else {
        bkMsg('✗ Save failed','text-danger');
      }
    }).catch(function(){ bkMsg('✗ Could not save schedule','text-danger'); });
}
// Restore a game server from one of its backups (routes/game_restore: its permission, server access and the
// typed name are checked there); the run goes on in the background and the server's own card shows it.
function restoreGameBackup(btn){
  var name=btn.getAttribute('data-name'), gid=btn.getAttribute('data-gid'), server=btn.getAttribute('data-server')||'';
  confirmDialog({title:'Restore from backup', icon:'arrow-counterclockwise', confirmClass:'btn-danger', confirmLabel:'Restore',
    bodyText:tf('Restore {server} from this backup?\n\n{name}\n\nEvery file of the server is replaced with the copy in the archive: its world, configs and LinuxGSM files. The server is stopped first, and a fresh backup of its current state is taken before anything is replaced, so you can go back. A running server is started again afterwards.', {server: server, name: name}),
    requireText: server, requireLabel: tf('Type the server name to confirm'),
    onConfirm:function(){ _bkStepUp(function(){
      btn.disabled=true;
      fetch(MOUNT+'/api/panel/backup/game/'+gid+'/restore',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name:name, confirm:server})})
        .then(r=>r.json()).then(function(d){
          bkMsg((d.success?'✓ ':'✗ ')+(d.message||''), d.success?'text-success':'text-danger');
          btn.disabled=false; loadBackups();
        }).catch(function(){ bkMsg('✗ '+tf('Restore failed'),'text-danger'); btn.disabled=false; });
    }); }});
}
function deleteGameBackup(btn){
  var name=btn.getAttribute('data-name'), gid=btn.getAttribute('data-gid');
  confirmDialog({title:'Delete backup', icon:'trash', confirmClass:'btn-danger', confirmLabel:'Delete',
    bodyText:tf('Delete this game-server backup?\n\n{name}', {name: name}),
    onConfirm:function(){
      btn.disabled=true; btn.innerHTML='<span class="spinner-border spinner-border-sm"></span>';
      bkMsg('Deleting…','text-secondary');
      fetch(MOUNT+'/api/panel/backup/game/'+gid+'/delete',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name:name})})
        .then(r=>r.json()).then(function(d){
          bkMsg((d.success?'✓ ':'✗ ')+(d.message||''), d.success?'text-success':'text-danger');
          if(window.toast) toast((d.success?'✓ ':'✗ ')+(d.message||(d.success?'Backup deleted':'Delete failed')), d.success?'success':'danger');
          loadBackups();
        }).catch(function(){ bkMsg('✗ Delete failed','text-danger'); if(window.toast) toast('✗ Delete failed — connection error','danger'); btn.disabled=false; btn.innerHTML='<i class="bi bi-trash"></i>'; });
    }});
}
function deleteBackup(name,btn){
  confirmDialog({title:'Delete backup', icon:'trash', confirmClass:'btn-danger', confirmLabel:'Delete',
    bodyText:tf('Delete this backup?\n\n{name}', {name: name}),
    onConfirm:function(){ _bkStepUp(function(){
      if(btn) btn.disabled=true;
      fetch(MOUNT+'/api/panel/backup/delete',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name:name})})
        .then(r=>r.json()).then(function(d){ bkMsg((d.success?'✓ ':'✗ ')+(d.message||''), d.success?'text-success':'text-danger'); loadBackups(); })
        .catch(function(){ bkMsg('✗ Delete failed','text-danger'); if(btn) btn.disabled=false; });
    }); }});
}
// A panel backup's restore too (see saveBackupSettings above): a typed passphrase is not lost to the
// confirm page. `cancelled` (optional) runs when the password dialog is closed unconfirmed.
function _bkStepUp(go, cancelled){
  if(window.stepUpThen) window.stepUpThen(go, window.STEP_UP_TOTP === true, cancelled); else go();
}
function restoreBackup(name,encrypted,btn){
  confirmDialog({title:'Restore backup', icon:'arrow-counterclockwise', confirmClass:'btn-danger', confirmLabel:'Restore',
    bodyText:tf('Restore this backup?\n\n{name}\n\nThis OVERWRITES the panel\'s current database, settings and keys, then restarts the panel. A pre-restore safety backup is taken first.', {name: name}),
    onConfirm:function(){ _bkStepUp(function(){
      if(btn) btn.disabled=true;
      bkMsg('Restoring…','text-secondary');
      // No passphrase on the first attempt even for an encrypted archive: the server falls back to
      // the configured one, which is the right key for every backup this panel wrote. Only an
      // archive from ANOTHER panel (or from before the passphrase changed) needs to be asked for,
      // so the common case stays one click.
      void _bkRestore(name, null, btn, encrypted);   // _bkRestore ends in its own .catch
    }); }});
}
function _bkRestore(name, passphrase, btn, encrypted, skipSafety){
  var body={name:name}; if(passphrase) body.passphrase=passphrase;
  if(skipSafety) body.skip_safety_backup=true;
  return fetch(MOUNT+'/api/panel/backup/restore',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)})
    .then(r=>r.json()).then(function(d){
      if(_bkRestoreWantsPassphrase(d, encrypted)){
        if(btn) btn.disabled=false;
        bkMsg('','text-secondary');
        _bkAskPassphrase(name, btn);
        return;
      }
      // The pre-restore safety copy could not be written. The server refuses rather than
      // overwriting the keys with no way back, and this is where the operator says to go ahead —
      // which is the whole point of refusing: the decision reaches a person, before the fact.
      if(_bkRestoreWantsSkipSafety(d, skipSafety)){
        if(btn) btn.disabled=false;
        bkMsg('','text-secondary');
        _bkAskSkipSafety(name, passphrase, btn, encrypted, d.message||'');
        return;
      }
      _bkRestoreDone(d, btn);
    })
    .catch(function(){ bkMsg('The panel is restarting — reconnect in a moment.','text-warning'); });
}
// A restore refused for want of the archive's passphrase (asked only of an encrypted archive).
// `needs` is the server's machine-readable answer (backup.restore_needs). The message is
// translated, so matching its English words never fired for a Spanish or French viewer.
function _bkRestoreWantsPassphrase(d, encrypted){
  return !d.success && encrypted && d.needs === 'passphrase';
}
// A restore refused because the pre-restore safety copy could not be written, when the operator
// has not already said to go ahead without one.
function _bkRestoreWantsSkipSafety(d, skipSafety){
  return !d.success && !skipSafety && d.needs === 'skip_safety';
}
// Any other answer: say it, and reload once a restore has gone through (the panel restarts).
function _bkRestoreDone(d, btn){
  bkMsg((d.success?'✓ ':'✗ ')+(d.message||''), d.success?'text-success':'text-danger');
  if(d.success){ setTimeout(function(){ location.reload(); }, 8000); } else if(btn){ btn.disabled=false; }
}
function _bkAskSkipSafety(name, passphrase, btn, encrypted, why){
  confirmDialog({title:'No safety copy', icon:'exclamation-triangle',
    confirmLabel:'Restore anyway', confirmClass:'btn-danger',
    bodyText:why,
    onConfirm:function(){ _bkStepUp(function(){
      // A plain confirmDialog has already closed itself by the time this runs (panel.js) — only
      // the requirePassword form leaves it open for the caller.
      if(btn) btn.disabled=true;
      bkMsg('Restoring…','text-secondary');
      void _bkRestore(name, passphrase, btn, encrypted, true);   // _bkRestore ends in its own .catch
    }); }});
}
function _bkAskPassphrase(name, btn){
  confirmDialog({title:'Passphrase needed', icon:'shield-lock', confirmLabel:'Restore',
    confirmClass:'btn-danger', requirePassword:true,
    requireLabel:'Backup passphrase',
    requirePlaceholder:'The passphrase this backup was written with', requireAutocomplete:'new-password',
    bodyText:'This backup is encrypted, and this panel\'s configured passphrase does not open it — it was written by another panel, or before the passphrase was changed.',
    // The passphrase dialog stays open under the password one, so a cancelled confirmation keeps what
    // was typed, and api.ready() (the cancel hook below) puts its Restore back from busy.
    onConfirm:function(val, api){ _bkStepUp(function(){
      fetch(MOUNT+'/api/panel/backup/restore',{method:'POST',headers:{'Content-Type':'application/json'},
            body:JSON.stringify({name:name, passphrase:val})})
        .then(r=>r.json()).then(function(d){
          if(d.success){ api.close(); bkMsg('✓ '+(d.message||'Restoring…'),'text-success');
                         setTimeout(function(){ location.reload(); }, 8000); }
          // The passphrase opened the archive, and THEN the safety copy could not be written. That
          // refusal says "Confirm again to restore without one", but pressing Restore here re-posts
          // without skip_safety_backup and gets the same refusal for ever. Hand it to the same
          // dialog _bkRestore uses, carrying the passphrase that worked.
          else if(!d.success && d.needs === 'skip_safety'){
            api.close();
            _bkAskSkipSafety(name, val, btn, true, d.message||'');
          }
          else api.error(d.message||'Could not restore.');
        })
        .catch(function(){ api.close(); bkMsg('The panel is restarting — reconnect in a moment.','text-warning'); });
    }, function(){ api.ready(); }); }});
}

function bkShowEncState(on, short){
  var badge=document.getElementById('bk-enc-status');
  if(badge){ badge.textContent = on?'On':'Off'; badge.className = 'badge '+(on?'bg-success':'bg-secondary'); }
  var off=document.getElementById('bk-pass-off'); if(off) off.style.display = on?'':'none';
  _bkShowShortNote(on && short);
  var box=document.getElementById('bk-pass');
  // Never repopulated from the server — it is never sent there. NOT cleared here: this runs on every
  // refresh of the card, a dozen of them after a "Back up now", and wiped a passphrase mid-typing.
  // Saving or turning encryption off clears it (_r29c_bkPassDone), so a saved passphrase is still
  // not left sitting in a form field for the next person at this screen.
  // A placeholder cannot wrap, so it has to fit the box: at 375px the field holds ~267px, and
  // "Set a new passphrase to replace the current one" needed 293px in English (more in es/fr).
  if(box) box.placeholder = on ? 'Enter a new passphrase to change it'
                               : 'Passphrase — at least 15 characters';
}
// A passphrase set while the floor was 12: still used, with a note (never a block) to replace it.
function _bkShowShortNote(show){ var sh=document.getElementById('bk-pass-short'); if(sh) sh.style.display = show?'':'none'; }
function _r29c_bkPassDone(){ var box=document.getElementById('bk-pass'); if(box) box.value=''; }
function saveBackupPassphrase(btn){
  var box=document.getElementById('bk-pass'); var pass=(box&&box.value)||'';
  if(pass.length<15){ bkMsg('✗ Use at least 15 characters','text-danger'); if(box) box.focus(); return; }
  confirmDialog({title:'Encrypt new backups', icon:'shield-lock', confirmLabel:'Turn on encryption',
    bodyText:'From now on every new backup is encrypted with this passphrase.\n\nWrite it down somewhere other than this machine FIRST. There is no reset and no recovery — if you lose it, every backup written with it is permanently unreadable, including the one you would restore from.',
    onConfirm:function(){ _bkStepUp(function(){
      if(btn) btn.disabled=true;
      _r30c_bkSave(MOUNT+'/api/panel/backup/settings', {passphrase:pass})
        .then(r=>r.json()).then(function(d){
          if(btn) btn.disabled=false;
          if(d.success){ _r29c_bkPassDone(); bkMsg('✓ New backups will be encrypted','text-success'); loadBackups(); }
          else bkMsg('✗ '+(d.message||'Could not save'),'text-danger');
        }).catch(function(){ if(btn) btn.disabled=false; bkMsg('✗ Could not save','text-danger'); });
    }); }});
}
function clearBackupPassphrase(btn){
  confirmDialog({title:'Turn off backup encryption', icon:'unlock', confirmClass:'btn-danger',
    confirmLabel:'Turn off',
    bodyText:'New backups will be written unencrypted — database, settings and BOTH encryption keys in one openable file.\n\nArchives already encrypted stay encrypted, and still need their passphrase to restore.',
    onConfirm:function(){ _bkStepUp(function(){
      if(btn) btn.disabled=true;
      _r30c_bkSave(MOUNT+'/api/panel/backup/settings', {passphrase:''})
        .then(r=>r.json()).then(function(d){
          if(btn) btn.disabled=false;
          if(d.success) _r29c_bkPassDone();
          bkMsg(d.success?'✓ Encryption off':'✗ Could not save', d.success?'text-warning':'text-danger');
          loadBackups();
        }).catch(function(){ if(btn) btn.disabled=false; bkMsg('✗ Could not save','text-danger'); });
    }); }});
}

// The uninstall confirm used to live here. It moved to panel.js so that the SAME gate — type the
// server's username, and the warning that this deletes every backup too — works on the dashboard,
// which is where the servers are. Delegated on document, so both pages get it from one place.

loadSshStatus();                     // public-SSH controls now exist on both local + remote (no-ops if absent)
if(IS_LOCAL){ checkPanelUpdate(false); loadPanelBranches(); loadIntegrity(); loadDbStats(); loadEncStatus(); loadAutoUpd(); loadBackups(); } // panel-only cards
// The live read runs every 2 s only while something it paints is on screen: the Live Resources
// card, or the header's Reachable badge. On another tab (the card is hidden) or scrolled past both,
// it costs a request, a read of the host and ~1.6 KB of traffic every 2 s for nothing anyone sees.
// When either comes back into view, it reads at once if the last read is a poll old.
var _liveOnScreen = new Set(), _liveWatched = false, _liveAt = 0;
function _livePoll(){ _liveAt = Date.now(); pollLive(); }
function _liveSeen(){ return !_liveWatched || _liveOnScreen.size > 0; }
if('IntersectionObserver' in window){
  var _liveIO = new IntersectionObserver(function(entries){
    entries.forEach(function(e){ if(e.isIntersecting) _liveOnScreen.add(e.target); else _liveOnScreen.delete(e.target); });
    if(_liveSeen() && !document.hidden && Date.now() - _liveAt >= 2000) _livePoll();
  });
  ['.live-res', '#remote-status'].forEach(function(sel){
    var el = document.querySelector(sel);
    if(el){ _liveIO.observe(el); _liveWatched = true; }
  });
}
_livePoll();
pollWhenVisible(function(){ if(_liveSeen()) _livePoll(); }, 2000);

// ── Discover + import existing LinuxGSM servers on this host ──────────
function scanExisting(){
  var btn=document.getElementById('disc-scan-btn'), out=document.getElementById('disc-result');
  if(btn){ btn.disabled=true; btn.innerHTML='<span class="spinner-border spinner-border-sm"></span> Scanning…'; }
  // Every fixed word inside #disc-result goes through _discT: the container is data-no-i18n (it
  // holds account names read off the host), so the page's translator never reaches it.
  if(out) out.innerHTML='<span class="text-secondary small"><i class="bi bi-hourglass-split"></i> '+escapeHtml(_discT('Scanning every user account on this host…'))+'</span>';
  fetch(MOUNT+'/api/remote/'+REMOTE_ID+'/discover').then(function(r){return r.json();}).then(function(d){
    if(!out) return;
    if(d.error){ out.innerHTML='<span class="text-danger small">'+escapeHtml(d.error)+'</span>'; return; }  // nosemgrep
    var s=d.servers||[];
    if(!s.length){ out.innerHTML='<span class="text-secondary small"><i class="bi bi-check2"></i> '+escapeHtml(_discT('No new LinuxGSM servers found — anything already in the panel is skipped.'))+'</span>'; prependContentNotes(out, d.content); return; }
    var rows=s.map(function(g){
      return '<tr>'
        +'<td><input type="checkbox" class="form-check-input disc-chk" checked data-user="'+escapeHtml(g.user)+'"'
        +' data-game="'+escapeHtml(g.game_type)+'" data-autostart="'+(g.autostart?1:0)+'"></td>'
        +'<td class="font-monospace">'+escapeHtml(g.user)+(g.autostart?' <span class="badge bg-success fs-r58">'+escapeHtml(_discT('autostart'))+'</span>':'')+'</td>'
        +'<td>'+escapeHtml(g.game_name||g.game_type)+'</td>'
        +(g.port ? '<td>'+Number(g.port)+'</td>'
                 : '<td title="'+escapeHtml(_discT('Not in its LinuxGSM config: read from LinuxGSM when imported'))+'">—</td>')
        +'<td>'+(g.backups||0)+'</td>'
        +'<td>'+(g.mods||0)+'</td>'
        +'<td>'+(g.cron||0)+'</td></tr>';
    }).join('');
    out.innerHTML='<div class="table-responsive"><table class="table table-sm align-middle mb-2">'  // nosemgrep
      +'<thead><tr><th class="w-1p"><input type="checkbox" class="form-check-input" checked' + _da('discToggleAll', ['@self'])
      +' aria-label="'+escapeHtml(_discT('Select all'))+'"></th>'
      +'<th>'+escapeHtml(_discT('User'))+'</th><th>'+escapeHtml(_discT('Game'))+'</th><th>'+escapeHtml(_discT('Port'))+'</th>'
      +'<th title="'+escapeHtml(_discT('LinuxGSM backups on disk'))+'">'+escapeHtml(_discT('Backups'))+'</th>'
      +'<th title="'+escapeHtml(_discT('Installed mods'))+'">'+escapeHtml(_discT('Mods'))+'</th>'
      +'<th title="'+escapeHtml(_discT('Cron entries for this user'))+'">'+escapeHtml(_discT('Cron'))+'</th></tr></thead>'
      +'<tbody>'+rows+'</tbody></table></div>'
      +'<button class="btn btn-sm btn-primary"' + _da('importExisting', ['@self']) + '><i class="bi bi-plus-circle"></i> '+escapeHtml(_discT('Import selected'))+'</button> <span id="disc-msg" class="small ms-2"></span>';
    prependContentNotes(out, d.content);
  }).catch(function(){ if(out) out.innerHTML='<span class="text-danger small">'+escapeHtml(_discT('Scan failed.'))+'</span>'; })
  .finally(function(){ if(btn){ btn.disabled=false; btn.innerHTML='<i class="bi bi-search"></i> Scan'; } })
  .catch(function(){ /* failure already reported above; this only stops a throwing cleanup going unhandled */ });
}
// Say what the scan left out, and why. A GMod content box installs each mountable game through
// LinuxGSM, so the host scan sees every one of them as a server — this table used to show one
// account repeated once per game, none of which could actually be imported. Dropping them
// silently would only move the confusion, so name the account and the games.
//
// Built as DOM nodes rather than concatenated markup: the account name comes off the host's /home
// listing, and textContent cannot be talked into being markup, however it got there. Also keeps
// this out of tests/html_sink_baseline.json, which is meant to shrink.
// Say when something was asked for and not created. The server refuses an account that would
// produce more than one server — a host keys its servers on the Linux user — and reporting only
// the successes made a partial import read as a clean one. Appended as a node for the same reason
// as prependContentNotes: these names came off the host.
// #disc-result is data-no-i18n as a whole (the template's guard: it holds account names read off
// the host), so the page's translator never reaches anything built inside it, and a fixed sentence
// there stayed English whatever its catalog entry. Such a sentence is translated as it is built,
// with i18n.js's t(); every name and reason beside it stays as it is.
function _discT(s){ return window.t ? window.t(s) : s; }
function appendSkippedNote(msg, skipped){
  var sk=(skipped||[]).filter(function(u,i,a){ return a.indexOf(u)===i; });
  if(!msg || !sk.length) return;
  var span=document.createElement('span');
  span.className='text-warning ms-1';
  // The count and the account names are data; only the word is translated.
  span.textContent=_discT('Skipped')+' ('+sk.length+'): '+sk.join(', ')+'.';
  msg.appendChild(span);
}
// An imported account the helper would not put in the panel's game-account group (it can already
// reach root, or the enrolment failed). On a host where the panel's sudo is limited to its helper,
// the panel cannot control that server, so say so here instead of on every later action.
function appendEnrolNote(msg, notEnrolled){
  if(!msg || !notEnrolled || !notEnrolled.length) return;
  var box=document.createElement('div'); box.className='text-warning small mt-1';
  var head=document.createElement('div');
  head.textContent=_discT('Imported, but not added to the panel\u2019s game-account group. Where the panel\u2019s sudo is limited to its helper, it cannot control these servers.');
  box.appendChild(head);
  notEnrolled.forEach(function(n){
    var row=document.createElement('div'); row.className='font-monospace text-break';
    row.setAttribute('data-no-i18n','');
    row.textContent=(n.user||'?')+': '+(n.reason||'');
    box.appendChild(row);
  });
  msg.appendChild(box);
}
// Why each server that was asked for was left out, when others were imported (with nothing
// imported, the server's message already names them). An account the host says can reach root, or
// a server whose port could not be read: the panel stores only a port it read on the host, so a
// server it cannot read one for is not imported rather than imported on a guess.
function appendNotImportedNote(msg, items){
  if(!msg || !items || !items.length) return;
  var box=document.createElement('div'); box.className='text-warning small mt-1';
  var head=document.createElement('div');
  head.textContent=_discT('Not imported:');
  box.appendChild(head);
  items.forEach(function(n){
    var row=document.createElement('div'); row.className='font-monospace text-break';
    row.setAttribute('data-no-i18n','');
    row.textContent=(n.user||'?')+': '+(n.reason||'');
    box.appendChild(row);
  });
  msg.appendChild(box);
}
// Imported servers set to the same port as another server on this host (both new, or one already
// in the panel). They ARE imported — it is their configured port — but two of them run at once only
// when one uses the port for TCP only and the other for UDP only, or each has an address of its own;
// and the panel reads up/down by port, so a stopped one may read online while the other runs. The
// two sentences are fixed, and translated (_discT); each port's line is data — a number and server
// names, which are user-authored — so it is text, and kept from the translator.
function appendSharedPortNote(msg, shared){
  if(!msg || !shared || !shared.length) return;
  var box=document.createElement('div'); box.className='text-warning small mt-1';
  var head=document.createElement('div');
  head.textContent=_discT('Servers that share a port:');
  box.appendChild(head);
  shared.forEach(function(s){
    var row=document.createElement('div'); row.className='font-monospace text-break';
    row.setAttribute('data-no-i18n','');
    row.textContent=Number(s.port)+': '+(s.servers||[]).join(', ');
    box.appendChild(row);
  });
  var tail=document.createElement('div');
  tail.textContent=_discT('No two servers on the same port can run at the same time unless one uses only TCP on it and the other only UDP, or each is bound to its own IP address. While one runs, the panel cannot tell them apart by port, so a stopped one may read online.');
  box.appendChild(tail);
  msg.appendChild(box);
}
function prependContentNotes(out, content){
  if(!out || !content || !content.length) return;
  var frag=document.createDocumentFragment();
  content.forEach(function(c){
    var games=c.games||[], n=games.length;
    var div=document.createElement('div'); div.className='text-secondary small mb-2';
    var icon=document.createElement('i'); icon.className='bi bi-info-circle';
    div.appendChild(icon);
    // One fixed sentence, then the data (the account, its count and its games) after it: a sentence
    // with the count and the account inside it could not be translated.
    div.appendChild(document.createTextNode(' '+_discT('Skipped GMod content installs — mountable content, not servers:')+' '));
    var who=document.createElement('span'); who.className='font-monospace'; who.textContent=c.user||'?';
    div.appendChild(who);
    div.appendChild(document.createTextNode(' ('+n+': '+games.join(', ')+')'));
    frag.appendChild(div);
  });
  out.insertBefore(frag, out.firstChild);
}
function discToggleAll(cb){ document.querySelectorAll('.disc-chk').forEach(function(c){ c.checked=cb.checked; }); }
function importExisting(btn){
  var picks=[], msg=document.getElementById('disc-msg');
  document.querySelectorAll('.disc-chk:checked').forEach(function(c){
    // No port: the panel stores only a port it reads on the host itself, never one sent from here.
    picks.push({user:c.getAttribute('data-user'), game_type:c.getAttribute('data-game'),
                autostart:c.getAttribute('data-autostart')==='1'});
  });
  if(!picks.length){ if(msg) msg.innerHTML='<span class="text-warning">'+escapeHtml(_discT('Select at least one.'))+'</span>'; return; }
  btn.disabled=true; btn.innerHTML='<span class="spinner-border spinner-border-sm"></span> '+escapeHtml(_discT('Importing…'));
  fetch(MOUNT+'/api/remote/'+REMOTE_ID+'/import',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({servers:picks})})
    .then(function(r){return r.json();}).then(function(d){
      var n=(d.added||[]).length;
      if(n){ window.toast(_discT('Imported')+' '+n, 'success');
             if(msg) msg.innerHTML='<span class="text-success">'+escapeHtml(_discT('Imported'))+' '+n+' — '  // nosemgrep
                                   +escapeHtml(_discT('see the Game Servers list.'))+'</span>';
             btn.disabled=false; btn.innerHTML='<i class="bi bi-plus-circle"></i> '+escapeHtml(_discT('Import selected'));
             window.refreshSection('#host-servers-card'); }   // show the new rows in place, no reload
      else { if(msg) msg.innerHTML='<span class="text-danger">'+escapeHtml(d.message||_discT('Nothing imported.'))+'</span>';  // nosemgrep
             btn.disabled=false; btn.innerHTML='<i class="bi bi-plus-circle"></i> '+escapeHtml(_discT('Import selected')); }
      appendSkippedNote(msg, d.skipped);
      if(n) appendNotImportedNote(msg, (d.refused||[]).concat(d.unread||[]));
      appendEnrolNote(msg, d.not_enrolled);
      appendSharedPortNote(msg, d.shared_ports);
    }).catch(function(){ if(msg) msg.innerHTML='<span class="text-danger">'+escapeHtml(_discT('Import failed.'))+'</span>';
             btn.disabled=false; btn.innerHTML='<i class="bi bi-plus-circle"></i> '+escapeHtml(_discT('Import selected')); });
}
