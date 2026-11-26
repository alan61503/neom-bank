// Live activity stream over Server-Sent Events (/activity/stream). textContent only.
(function () {
  'use strict';
  var K = window.Kaveri; if (!K || !window.EventSource) return;
  var $ = K.$, el = K.el;
  var rows = $('#act-rows'); if (!rows) return;
  var empty = $('#act-empty'), dot = $('#act-dot');
  var paused = false, filter = 'all';
  var n = { http: 0, db: 0, blocked: 0, alert: 0 };

  function setText(id, v) { var e = $('#' + id); if (e) e.textContent = String(v); }
  function badge(cls, txt) { return el('span', 'badge ' + cls, txt); }

  function statusCls(s) {
    if (s >= 500) return 'b-critical';
    if (s === 403 || s === 423 || s === 429) return 'b-high';
    if (s >= 400) return 'b-medium';
    return 'b-ok';
  }

  function row(e) {
    var tr = el('tr', 'act-row' + (e.type === 'http' && (e.status === 403 || e.status === 423 || e.status === 429) ? ' v-block' : '') + (e.type === 'http' && /leak/.test(e.verdict || '') ? ' v-leak' : '')); tr.setAttribute('data-type', e.type);
    tr.appendChild(el('td', 'mono muted', e.at ? new Date(e.at).toLocaleTimeString('en-GB') : ''));
    if (e.type === 'http') {
      var f = el('td'); f.appendChild(badge('b-info', 'HTTP')); tr.appendChild(f);
      var ev = el('td'); var m = el('span', 'mono'); m.appendChild(el('b', null, e.method + ' ')); m.appendChild(document.createTextNode(e.path)); ev.appendChild(m); tr.appendChild(ev);
      tr.appendChild(el('td', 'mono small', e.ip || '—'));
      var v = el('td'); v.appendChild(badge(statusCls(e.status), String(e.status))); if (e.verdict) { v.appendChild(document.createTextNode(' ')); v.appendChild(el('span', 'small muted', e.verdict)); } tr.appendChild(v);
    } else {
      var fd = el('td'); fd.appendChild(badge('b-gold', 'DB')); tr.appendChild(fd);
      var ed = el('td'); var md = el('span', 'mono'); md.appendChild(el('b', null, e.op + ' ')); md.appendChild(document.createTextNode(e.table + (e.rowid != null ? '#' + e.rowid : ''))); ed.appendChild(md);
      ed.appendChild(document.createTextNode(' ')); ed.appendChild(el('span', 'small muted', e.change || '')); tr.appendChild(ed);
      tr.appendChild(el('td', 'small muted', 'server'));
      tr.appendChild(el('td', 'mono small', e.changes != null ? e.changes + ' row(s)' : ''));
    }
    if (filter !== 'all' && e.type !== filter) tr.classList.add('hidden');
    return tr;
  }

  function add(e) {
    if (empty) empty.classList.add('hidden');
    rows.insertBefore(row(e), rows.firstChild);
    while (rows.children.length > 200) rows.removeChild(rows.lastChild);
    if (e.type === 'http') {
      n.http += 1; setText('act-http', n.http);
      if (e.status === 403 || e.status === 423 || e.status === 429) { n.blocked += 1; setText('act-blocked', n.blocked); }
      if (e.verdict && /alert/i.test(e.verdict)) { n.alert += 1; setText('act-alert', n.alert); }
    } else { n.db += 1; setText('act-db', n.db); }
  }

  var es = new EventSource('/staff/activity/stream');
  es.addEventListener('hello', function () { if (dot) dot.classList.add('live'); });
  es.onerror = function () { if (dot) dot.classList.remove('live'); };
  es.addEventListener('activity', function (ev) { if (!paused) add(JSON.parse(ev.data)); });

  var pause = $('#act-pause');
  if (pause) pause.addEventListener('click', function () { paused = !paused; pause.textContent = paused ? 'Resume' : 'Pause'; pause.classList.toggle('btn-primary', paused); });
  var clear = $('#act-clear');
  if (clear) clear.addEventListener('click', function () { rows.innerHTML = ''; if (empty) empty.classList.remove('hidden'); });

  K.$$('.seg-tabs .seg').forEach(function (b) {
    b.addEventListener('click', function () {
      K.$$('.seg-tabs .seg').forEach(function (x) { x.classList.remove('on'); });
      b.classList.add('on'); filter = b.getAttribute('data-filter');
      K.$$('.act-row', rows).forEach(function (tr) { tr.classList.toggle('hidden', filter !== 'all' && tr.getAttribute('data-type') !== filter); });
    });
  });
})();
