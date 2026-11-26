// Live SOC feed over Server-Sent Events (/soc/stream). Renders traffic, alerts and run
// progress with textContent only (no HTML injection), and wires the response buttons.
(function () {
  'use strict';
  var K = window.Kaveri; if (!K || !window.EventSource) return;
  var $ = K.$, $$ = K.$$, el = K.el;
  var feed = $('#feed'), alerts = $('#alert-list'), mini = $('#mini-feed'), labAlerts = $('#lab-alerts');
  if (!feed && !alerts && !mini && !labAlerts) return;
  var canRespond = !!$('meta[name="can-respond"]');
  var live = $('#live-dot');

  var es = new EventSource('/staff/soc/stream');
  es.addEventListener('hello', function () { if (live) live.classList.add('live'); });
  es.onerror = function () { if (live) live.classList.remove('live'); };

  function time() { return new Date().toLocaleTimeString('en-IN', { hour12: false }); }
  function prepend(list, node, max) { list.insertBefore(node, list.firstChild); while (list.children.length > (max || 80)) list.removeChild(list.lastChild); }

  es.addEventListener('traffic', function (e) {
    if (!feed) return;
    var d = JSON.parse(e.data);
    var li = el('li');
    li.appendChild(el('span', 't', time()));
    var txt;
    if (d.note) txt = d.note;
    else txt = (d.kind || '').toUpperCase() + ' ' + (d.src || '?') + ' → ' + (d.dst || d.target || '?') + (d.port ? ':' + d.port : '') +
      (d.user ? ' user=' + d.user + (d.success === false ? ' FAIL' : d.success ? ' OK' : '') : '') +
      (d.payload ? ' "' + d.payload + '"' : '') + (d.bytes ? ' ' + Math.round(d.bytes / 1e6) + ' MB' : '');
    var s = el('span', d.dropped || d.note ? 'drop' : null, txt + (d.dropped ? ' — ' + d.why : ''));
    li.appendChild(s);
    prepend(feed, li, 120);
    var em = $('#feed-empty'); if (em) em.remove();
  });

  var counts = {};
  es.addEventListener('alert', function (e) {
    var a = JSON.parse(e.data);
    ['critical', 'high', 'medium', 'low'].forEach(function (s) {
      var c = $('#sev-' + s); if (c && a.severity === s) c.textContent = String(Number(c.textContent || 0) + 1);
    });
    var open = $('#open-count'); if (open && a.status === 'open') open.textContent = String(Number(open.textContent || 0) + 1);
    if (alerts) { prepend(alerts, card(a), 60); var em = $('#alerts-empty'); if (em) em.remove(); }
    if (mini) { var li = el('li'); li.appendChild(el('span', 't', time())); li.appendChild(el('span', 'sev-' + a.severity, a.severity.toUpperCase() + ' ' + a.rule + ' — ' + (a.src_ip || ''))); prepend(mini, li, 8); var me = $('#mini-empty'); if (me) me.remove(); }
    if (labAlerts && a.scenario === 'sqli-lab') { prepend(labAlerts, card(a, true), 12); var le = $('#lab-empty'); if (le) le.remove(); }
    counts[a.severity] = (counts[a.severity] || 0) + 1;
    if (a.severity === 'critical' || a.severity === 'high') K.toast('ALERT ' + a.severity.toUpperCase() + ': ' + a.rule, 'err');
  });

  es.addEventListener('run', function (e) {
    var d = JSON.parse(e.data);
    var st = $('#run-status'); if (!st) return;
    st.textContent = d.state === 'started' ? 'Running "' + d.title + '" (' + d.total + ' events)…'
      : 'Finished "' + d.title + '": ' + d.events + ' events, ' + d.dropped + ' dropped by containment, ' + d.alerts + ' alert(s)';
    if (d.state === 'finished') K.toast('Scenario finished: ' + d.alerts + ' alert(s), ' + d.dropped + ' dropped', d.alerts ? 'err' : 'ok');
  });
  es.addEventListener('block', function (e) {
    var d = JSON.parse(e.data);
    K.toast('Containment: ' + (d.device ? d.device + ' quarantined' : d.ip + ' blocked at the firewall'), 'info');
  });

  function actionForm(a, path, label, cls) {
    var f = el('form', 'inline');
    f.method = 'post'; f.action = '/staff/soc/alerts/' + a.id + '/' + path;
    var h = el('input'); h.type = 'hidden'; h.name = '_csrf'; h.value = K.csrf; f.appendChild(h);
    var b = el('button', 'btn btn-sm ' + (cls || ''), label); b.type = 'submit'; f.appendChild(b);
    f.setAttribute('data-ajax', '1');
    return f;
  }
  function card(a, compact) {
    var c = el('div', 'alert-card sev-' + a.severity);
    var m = el('div', 'meta');
    m.appendChild(el('span', 'badge b-' + a.severity, a.severity.toUpperCase()));
    m.appendChild(el('b', null, a.rule));
    m.appendChild(el('span', 'badge b-info', a.mitre_id + ' ' + (a.mitre_name || '')));
    m.appendChild(el('span', 'badge', a.status));
    c.appendChild(m);
    c.appendChild(el('div', 'small', a.detail || ''));
    c.appendChild(el('div', 'small muted mono', '#' + a.id + ' · SID ' + a.sid + ' · src ' + (a.src_ip || '—') + ' → ' + (a.dst_ip || a.target || '—') + ' · ' + time()));
    if (canRespond && !compact && a.status === 'open') {
      var row = el('div', 'btn-row mt');
      if (a.response === 'block_ip' && a.block_ip) row.appendChild(actionForm(a, 'block', 'Block ' + a.block_ip, 'btn-danger'));
      if (a.response === 'quarantine' && a.device_id) row.appendChild(actionForm(a, 'quarantine', 'Quarantine ' + a.device_id, 'btn-danger'));
      if (a.response === 'quarantine' && a.block_ip) row.appendChild(actionForm(a, 'block', 'Block C2 ' + a.block_ip));
      if (a.response === 'revoke_sessions') row.appendChild(actionForm(a, 'revoke', 'Revoke sessions', 'btn-danger'));
      if (a.response === 'remediate') row.appendChild(actionForm(a, 'remediate', 'Auto-remediate', 'btn-danger'));
      row.appendChild(actionForm(a, 'incident', 'Declare incident'));
      row.appendChild(actionForm(a, 'ack', 'Acknowledge', 'btn-ghost'));
      c.appendChild(row);
    }
    return c;
  }

  // ajax response buttons + scenario launches (fall back to normal POST without JS)
  document.addEventListener('submit', function (e) {
    var f = e.target;
    if (!f.getAttribute || !f.getAttribute('data-ajax')) return;
    if (/\/incident$/.test(f.action)) return; // navigate to the breach clock page
    e.preventDefault();
    var data = {};
    $$('input,select', f).forEach(function (i) { if (i.name && i.name !== '_csrf') data[i.name] = i.value; });
    var url = f.getAttribute('action');
    K.post(url, data).then(function (j) {
      if (!j.ok) return K.toast(j.error || 'Action failed', 'err');
      K.toast(j.message || (j.started ? 'Scenario started — watch the live feed' : 'Done'), 'ok');
      var cardEl = f.closest('.alert-card');
      if (cardEl) { var row = f.closest('.btn-row'); if (row) row.remove(); cardEl.appendChild(el('div', 'small ok mt', (j.message || 'done'))); }
    });
  });
})();
