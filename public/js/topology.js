// Interactive topology: click a zone for its controls; send a packet and watch it hop
// through WAF / NGFW / IDS to the verdict computed server-side by lib/topology.js.
(function () {
  'use strict';
  var K = window.Kaveri; if (!K) return;
  var $ = K.$, $$ = K.$$, el = K.el;
  var svg = $('svg.topo'); if (!svg) return;
  var NS = 'http://www.w3.org/2000/svg';
  var info = null;

  fetch('/staff/api/topology', { credentials: 'same-origin' }).then(function (r) { return r.json(); }).then(function (j) {
    info = j;
    var byId = {}; j.nodes.forEach(function (n) { byId[n.id] = n; });
    info.byId = byId;
    var srcSel = $('#pk-src'); var ipIn = $('#pk-ip');
    if (srcSel && ipIn) {
      var setIp = function () { var n = j.defaultIp[srcSel.value]; ipIn.placeholder = n || ''; };
      srcSel.addEventListener('change', function () { ipIn.value = ''; setIp(); });
      setIp();
    }
  });

  // ---- node details panel
  function showNode(id) {
    if (!info) return;
    var n = info.byId[id]; if (!n) return;
    $$('.topo .node').forEach(function (g) { g.classList.toggle('sel', g.getAttribute('data-id') === id); });
    var p = $('#node-panel'); p.textContent = '';
    p.appendChild(el('div', 'eyebrow', n.zone));
    p.appendChild(el('h2', null, n.label));
    p.appendChild(el('p', 'muted small', n.sub));
    var tags = el('div', 'btn-row mb');
    if (n.enforce) tags.appendChild(el('span', 'badge b-deny', 'Policy enforcement point'));
    if (n.ids) tags.appendChild(el('span', 'badge b-dyn', n.ips ? 'Inline IPS' : 'NIDS sensor'));
    if (n.fw) tags.appendChild(el('span', 'badge b-info', 'zone: ' + n.fw));
    p.appendChild(tags);
    if (n.zoneInfo) {
      var dl = el('dl', 'kv');
      [['Trust level', n.zoneInfo.trust], ['Components', n.zoneInfo.components], ['Key controls', n.zoneInfo.controls]].forEach(function (kv) {
        dl.appendChild(el('dt', null, kv[0])); dl.appendChild(el('dd', null, kv[1]));
      });
      p.appendChild(dl);
    }
    if (n.vlan) {
      p.appendChild(el('h3', 'mt', 'VLAN ' + n.vlan.vlan + ' · ' + n.vlan.subnet));
      p.appendChild(el('p', 'small', n.vlan.devices + ' — permitted: ' + n.vlan.flows));
    }
    if (n.systems && n.systems.length) {
      p.appendChild(el('h3', 'mt', 'Systems & assets here'));
      var ul = el('ul', 'ticks small');
      n.systems.forEach(function (s) { ul.appendChild(el('li', null, s.system + ' (' + s.asset + ')')); });
      p.appendChild(ul);
    }
    if (n.devices && n.devices.length) {
      p.appendChild(el('h3', 'mt', 'IoT devices'));
      var ul2 = el('ul', 'ticks small');
      n.devices.forEach(function (d) { ul2.appendChild(el('li', null, d.id + ' ' + d.name + ' — ' + d.ip + (d.status === 'quarantined' ? ' [QUARANTINED]' : ''))); });
      p.appendChild(ul2);
    }
    if (n.rules && n.rules.length) {
      p.appendChild(el('h3', 'mt', 'Firewall rules touching this zone'));
      var t = el('table', 'tbl compact');
      n.rules.forEach(function (r) {
        var tr = el('tr');
        tr.appendChild(el('td', 'mono', '#' + r.n));
        var td = el('td'); td.appendChild(el('span', 'pill ' + (r.action === 'ALLOW' ? 'pill-allow' : 'pill-deny'), r.action)); tr.appendChild(td);
        tr.appendChild(el('td', 'small', r.text));
        t.appendChild(tr);
      });
      p.appendChild(t);
    }
    var src = $('#pk-src'); var dst = $('#pk-dst');
    if (n.fw && src && dst) {
      var row = el('div', 'btn-row mt');
      var a = el('button', 'btn btn-sm', 'Use as source'); a.type = 'button';
      a.addEventListener('click', function () { src.value = n.fw; src.dispatchEvent(new Event('change')); });
      var b = el('button', 'btn btn-sm', 'Use as destination'); b.type = 'button';
      b.addEventListener('click', function () { dst.value = n.fw; });
      row.appendChild(a); row.appendChild(b); p.appendChild(row);
    }
  }
  $$('.topo .node').forEach(function (g) {
    g.addEventListener('click', function () { showNode(g.getAttribute('data-id')); });
    g.addEventListener('keydown', function (e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); showNode(g.getAttribute('data-id')); } });
  });

  // ---- presets
  $$('[data-preset]').forEach(function (b) {
    b.addEventListener('click', function () {
      var p = JSON.parse(b.getAttribute('data-preset'));
      $('#pk-src').value = p.src; $('#pk-dst').value = p.dst; $('#pk-proto').value = p.proto; $('#pk-port').value = p.port;
      $('#pk-payload').value = p.payload || ''; $('#pk-ip').value = '';
      $('#pk-src').dispatchEvent(new Event('change'));
      $('#packet-form').requestSubmit();
    });
  });

  // ---- packet animation
  var running = false;
  var form = $('#packet-form');
  if (form) form.addEventListener('submit', function (e) {
    e.preventDefault();
    if (running) return;
    var data = {};
    ['src', 'dst', 'proto', 'port', 'srcIp', 'payload'].forEach(function (k) { var f = form.elements[k]; if (f && f.value !== '') data[k] = f.value; });
    K.post('/staff/api/packet', data).then(function (j) {
      if (!j.ok) return K.toast(j.error || 'Trace failed', 'err');
      animate(j.sim, j.flow);
    });
  });

  function animate(sim, flow) {
    running = true;
    $$('.topo .node').forEach(function (g) { g.classList.remove('hop-allow', 'hop-deny', 'hop-alert'); });
    $$('.topo .edge').forEach(function (e) { e.classList.remove('lit'); });
    var old = $('.topo .packet'); if (old) old.remove();
    var list = $('#hop-list'); list.textContent = '';
    var verdict = $('#packet-verdict'); verdict.className = 'verdict'; verdict.textContent = '';
    var dot = document.createElementNS(NS, 'circle');
    dot.setAttribute('r', '9'); dot.setAttribute('class', 'packet');
    svg.appendChild(dot);
    var hops = sim.hops; var i = 0;
    dot.setAttribute('cx', hops[0].x); dot.setAttribute('cy', hops[0].y);
    function stepTo(k) {
      var h = hops[k];
      var li = el('li');
      li.appendChild(el('b', null, h.label));
      var worst = 'allow';
      h.events.forEach(function (ev) {
        li.appendChild(el('span', 'ev ev-' + ev.type, ev.text));
        if (ev.type === 'deny') worst = 'deny'; else if (ev.type === 'alert' && worst !== 'deny') worst = 'alert';
      });
      list.appendChild(li);
      var g = $('.topo .node[data-id="' + h.node + '"]');
      if (g && h.events.length && k > 0) g.classList.add('hop-' + worst);
      if (worst === 'deny') dot.setAttribute('class', 'packet deny');
      if (k + 1 < hops.length) move(h, hops[k + 1], function () { stepTo(k + 1); });
      else finish();
    }
    function move(a, b, done) {
      var ed = $('.topo .edge[data-e="' + a.node + '|' + b.node + '"]') || $('.topo .edge[data-e="' + b.node + '|' + a.node + '"]');
      if (ed) ed.classList.add('lit');
      var t0 = null; var dur = 650;
      function frame(ts) {
        if (!t0) t0 = ts;
        var p = Math.min(1, (ts - t0) / dur); var e = p < .5 ? 2 * p * p : -1 + (4 - 2 * p) * p;
        dot.setAttribute('cx', a.x + (b.x - a.x) * e); dot.setAttribute('cy', a.y + (b.y - a.y) * e);
        if (p < 1) requestAnimationFrame(frame); else done();
      }
      requestAnimationFrame(frame);
    }
    function finish() {
      running = false;
      var ok = sim.decision === 'ALLOW';
      verdict.className = 'verdict ' + (ok ? 'verdict-allow' : 'verdict-deny');
      var head = el('div', 'verdict-head');
      head.appendChild(el('span', 'verdict-badge', sim.decision));
      var fwTxt = sim.firewall.rule != null ? ('Firewall: ' + sim.firewall.action + ' by ' + (sim.firewall.dynamic ? 'dynamic rule ' : 'rule ') + sim.firewall.rule + (sim.firewall.isDefault ? ' (default deny)' : '') + ' — ' + sim.firewall.note) : '';
      head.appendChild(el('span', null, fwTxt));
      verdict.appendChild(head);
      if (sim.idsAlerts && sim.idsAlerts.length) verdict.appendChild(el('p', 'small mt', 'IDS: ' + sim.idsAlerts.map(function (a) { return 'SID ' + a.sid + ' ' + a.rule + ' [' + a.mitre_id + ']'; }).join('; ') + ' — alert sent to the SOC.'));
      K.toast('Packet ' + flow.src + ' → ' + flow.dst + ':' + flow.port + ' = ' + sim.decision, ok ? 'ok' : 'err');
    }
    stepTo(0);
  }
})();
