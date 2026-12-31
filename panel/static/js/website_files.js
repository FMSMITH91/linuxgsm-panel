// The Files panel of a website (templates/_website_files.html): the site's docroot, as the site's own
// account, through /websites/<id>/files/*:
//   GET  list?path=   -> {success, path, entries: [{name, dir, size, editable}]}
//   GET  read?path=   -> {success, content}       GET download?path= (a link)
//   POST save {path, content} | mkdir {path, name, kind: folder|file} | rename {path, new_name} | delete {path}
//   POST upload (form: path, file)  | extract (form: path, archive)
// Paths are relative to the docroot; the server normalises them and refuses anything outside it, a
// link out of it, and an archive entry that is absolute, climbs out, or is a link or a device.
(function () {
  'use strict';
  var WS = window.WS;
  if (!WS || !WS.siteId) return;
  // path: the folder on screen. want: the folder last asked for (a new object per listing), so an earlier
  // folder's late answer is not drawn over it, and a refresh never undoes a folder just opened.
  // shown: the open file's text as it was read or last saved; edited() is a box holding something else. asked: the
  // latest file asked for (a new object per click), as want is for folders.
  var st = {path: '', want: {dir: ''}, file: '', loaded: false, shown: '', asked: null};
  function edited() { return !!st.file && WS.el('wf-text').value !== st.shown; }
  function close() { st.file = ''; WS.show('wf-editor', false); }
  function f(verb) { return WS.R.act(WS.siteId, 'files/' + verb); }
  function join(dir, name) { return dir ? dir + '/' + name : name; }
  function parent(p) { var i = p.lastIndexOf('/'); return i < 0 ? '' : p.slice(0, i); }
  function inside(p, top) { return p === top || p.indexOf(top + '/') === 0; }

  function entryRow(e) {
    var li = WS.node('li', 'ws-file');
    var p = join(st.path, e.name);
    var name = WS.node('button', 'btn btn-link btn-sm p-0 text-start text-break ws-file-name');
    name.type = 'button';
    name.appendChild(WS.icon(e.dir ? 'folder-fill text-warning' : 'file-earmark'));
    name.appendChild(WS.raw('span', 'ms-1', e.name));
    name.setAttribute('data-action', e.dir ? 'wsFilesGo' : (e.editable ? 'wsFilesEdit' : 'wsFilesDownload'));
    name.setAttribute('data-args', JSON.stringify([p]));
    li.appendChild(name);
    if (!e.dir && e.size != null) li.appendChild(WS.raw('span', 'small text-secondary ws-file-size', WS.size(e.size)));
    var acts = WS.node('span', 'ws-file-acts');
    if (!e.dir) acts.appendChild(iconButton('download', 'Download', 'wsFilesDownload', p));
    acts.appendChild(iconButton('pencil', 'Rename', 'wsFilesRename', p));
    acts.appendChild(iconButton('trash', 'Delete', 'wsFilesDelete', p));
    li.appendChild(acts);
    return li;
  }
  function iconButton(icon, label, action, p) {
    var b = WS.button('', icon, action, [p], 'btn-outline-secondary py-0');
    b.setAttribute('aria-label', WS.T(label));
    b.title = WS.T(label);
    return b;
  }
  function list(path) {
    st.want = {dir: path};
    var still = window.stillOn(function () { return st.want; });
    WS.get(f('list') + '?path=' + encodeURIComponent(path)).then(function (d) {
      if (!still()) return;
      var box = WS.clear(WS.el('wf-list'));
      if (!d || !d.success) { st.want = {dir: st.path}; WS.done(d, 'wf-msg'); return; }
      st.path = typeof d.path === 'string' ? d.path : path;
      st.loaded = true;
      WS.el('wf-path').textContent = '/' + st.path;
      var rows = d.entries || [];
      if (!rows.length) box.appendChild(WS.node('li', 'small text-secondary', WS.T('This folder is empty.')));
      rows.forEach(function (e) { box.appendChild(entryRow(e)); });
    });
  }
  function refresh() { list(st.want.dir); }
  window.wsFilesOpen = function () { if (!st.loaded) list(''); };
  window.wsFilesGo = function (p) { window.discardFirst(edited(), function () { st.asked = null; close(); list(p); }); };
  window.wsFilesUp = function () { window.wsFilesGo(parent(st.path)); };
  window.wsFilesDownload = function (p) { location.href = WS.url(f('download') + '?path=' + encodeURIComponent(p)); };
  window.wsFilesEdit = function (p) {
    window.discardFirst(edited(), function () {
      st.asked = {file: p};
      var still = window.stillOn(function () { return st.asked; }), was = WS.el('wf-text').value;
      WS.get(f('read') + '?path=' + encodeURIComponent(p)).then(function (d) {
        if (!still()) return;
        if (!d || !d.success) { WS.done(d, 'wf-msg'); return; }
        // Typed into the file still open while this one was read: asked again, for those edits.
        window.discardFirst(edited() && WS.el('wf-text').value !== was, function () { if (still()) showFile(p, d); });
      });
    });
  };
  function showFile(p, d) {
    st.file = p;
    WS.el('wf-editing').textContent = '/' + p;
    WS.el('wf-text').value = d.content || '';
    st.shown = WS.el('wf-text').value;       // as the box holds it (its line ends are LF)
    // U+FFFD stands for each byte that is not UTF-8 text; the server refuses a save that would write it over them.
    WS.el('wf-msg').textContent = (d.content || '').indexOf('\ufffd') < 0 ? '' : WS.T('This file may not be UTF-8 text. If it is not, saving it here is refused: download it, edit it, then upload it.');
    WS.show('wf-editor', true);
  }
  window.wsFilesClose = function () { window.discardFirst(edited(), function () { st.asked = null; close(); }); };
  window.wsFilesSave = function (e) {
    if (e && e.preventDefault) e.preventDefault();
    var text = WS.el('wf-text').value, a = WS.asked(function () { return st.file; }, '/' + st.file);
    WS.post(f('save'), {path: st.file, content: text}).then(function (d) {
      if (a.done(d, 'wf-msg') && a.still()) st.shown = text;
    });
  };
  function ask(title, value, go) {
    var inp = nameField(value);
    window.confirmDialog({title: WS.T(title), icon: 'pencil', confirmLabel: WS.T('Save'),
      bodyNode: inp, onConfirm: function () { go(inp.value.trim()); }});
  }
  function nameField(value) {
    var inp = WS.node('input', 'form-control form-control-sm');
    inp.type = 'text';
    inp.maxLength = 255;
    inp.value = value || '';
    inp.setAttribute('aria-label', WS.T('Name'));
    inp.setAttribute('autocomplete', 'off');
    return inp;
  }
  // Both are made by the server, which refuses a name already in the folder: a new file never empties one that is there.
  window.wsFilesNew = function (kind) {
    var dir = st.path;
    ask(kind === 'dir' ? 'New folder' : 'New file', '', function (name) {
      if (!name) return;
      WS.post(f('mkdir'), {path: dir, name: name, kind: kind === 'dir' ? 'folder' : 'file'}).then(function (d) {
        if (WS.done(d, 'wf-msg')) refresh();
      });
    });
  };
  // The open file follows its new name, and so does one inside a renamed folder: Save would otherwise write the
  // old path back beside the renamed one.
  function followRename(from, to) {
    if (!st.file || !inside(st.file, from)) return;
    st.file = to + st.file.slice(from.length);
    WS.el('wf-editing').textContent = '/' + st.file;
  }
  window.wsFilesRename = function (p) {
    var old = p.slice(p.lastIndexOf('/') + 1);
    ask('Rename', old, function (name) {
      if (!name || name === old) return;
      WS.post(f('rename'), {path: p, new_name: name}).then(function (d) {
        if (!WS.done(d, 'wf-msg')) return;
        followRename(p, join(parent(p), name));
        refresh();
      });
    });
  };
  window.wsFilesDelete = function (p) {
    window.confirmDialog({title: WS.T('Delete this?'), icon: 'trash', confirmClass: 'btn-danger', confirmLabel: WS.T('Delete'),
      bodyText: '/' + p, onConfirm: function () {
        WS.post(f('delete'), {path: p}).then(function (d) {
          if (!WS.done(d, 'wf-msg')) return;
          // Left open, the editor's Save would bring the deleted file back.
          if (st.file && inside(st.file, p)) close();
          refresh();
        });
      }});
  };
  window.wsFilesPick = function (id) { var i = WS.el(id); if (i) i.click(); };
  // `dir`: the folder the upload was started in, never the one on screen when a file's turn comes.
  function send(verb, field, dir, file, overwrite) {
    var fd = new FormData();
    fd.append('path', dir);
    fd.append(field, file);
    if (overwrite) fd.append('overwrite', '1');
    return WS.postForm(f(verb), fd);
  }
  // Each file in turn. The end says how many went up and why the others did not; a file whose name is already
  // there is offered Replace, which sends it again with overwrite (the server refuses to overwrite otherwise).
  function upload(files, dir, overwrite) {
    var res = {ok: 0, exists: [], failed: []};
    WS.say('wf-msg', WS.TF('Uploading {n} files…', {n: files.length}));
    return files.reduce(function (p, file) {
      return p.then(function () {
        return send('upload', 'file', dir, file, overwrite).then(function (d) {
          if (d && d.success) res.ok++;
          else if (d && d.exists) res.exists.push(file);
          else res.failed.push((d && d.message) || WS.T('That did not work. Nothing was changed.'));
        });
      });
    }, Promise.resolve()).then(function () { uploaded(res, files.length, dir); refresh(); });
  }
  function uploaded(res, total, dir) {
    var box = WS.el('wf-msg');
    var parts = [WS.TF('{ok} of {n} files uploaded.', {ok: res.ok, n: total})];
    if (res.exists.length) parts.push(WS.TF('Already there: {names}.', {names: res.exists.map(function (x) { return join(dir, x.name); }).join(', ')}));
    parts = parts.concat(res.failed.slice(0, 3));
    WS.say('wf-msg', parts.join(' '), res.ok === total ? 'ok' : 'err');
    if (!res.exists.length || !box) return;
    st.replace = {dir: dir, files: res.exists};
    box.appendChild(document.createTextNode(' '));
    box.appendChild(WS.button(WS.T('Replace them'), 'arrow-repeat', 'wsFilesReplace', [], 'btn-outline-warning py-0'));
  }
  window.wsFilesReplace = function () {
    var again = st.replace;
    st.replace = null;
    if (again) upload(again.files, again.dir, true);
  };
  window.wsFilesUpload = function () {
    var inp = WS.el('wf-upload');
    var files = Array.prototype.slice.call(inp.files || []);
    inp.value = '';
    if (files.length) upload(files, st.path, false);
  };
  window.wsFilesExtract = function () {
    var inp = WS.el('wf-archive');
    var file = inp.files && inp.files[0];
    if (!file) return;
    WS.say('wf-msg', WS.T('Uploading and checking the archive…'));
    send('extract', 'archive', st.path, file).then(function (d) { inp.value = ''; if (WS.done(d, 'wf-msg')) refresh(); });
  };
})();
