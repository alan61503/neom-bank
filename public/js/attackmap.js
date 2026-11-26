// Attack map: launch an attack, trace it hop by hop across the topology, show the blast
// radius (impact) and apply defences live. Path + impact come from /staff/api/attack-path
// (computed server-side from real firewall rules and device state); launching replays the
// mapped IDS scenario so real SOC alerts stream over /staff/soc/stream. No inline script/CSS.
(function () {
  'use strict';
  var K = window.Kaveri; if (!K) return;
  var $ = K.$, $$ = K.$$, el = K.el;
  var svg = $('svg.topo'); if (!svg) return;
  var NS = 'http://www.w3.org/2000/svg';
  var STATES = ['atk-source', 'atk-targeted', 'atk-probing', 'atk-compromised', 'atk-blocked', 'atk-contained', 'atk-safe'];
  var running = false;
  var current = ($('.atk-scn.sel') || $('.atk-scn') || {}).getAttribute ? ($('.atk-scn.sel') || $('.atk-scn')).getAttribute('data-chain') : null;

  function node(id) { return $('.topo .node[data-id="' + id + '"]'); }
  function clearMap() {
    $$('.topo .node').forEach(function (g) {
      g.classList.remove.apply(g.classList, STATES);
      var t = g.querySelector('.atk-tag'); if (t) t.textContent = '';
    });
    $$('.topo .edge').forEach(function (e) { e.classList.remove('atk-lit', 'atk-blocked'); });
    var ov = $('#atk-overlay'); if (ov) ov.textContent = '';
    var dot = svg.querySelector('.atk-packet'); if (dot) dot.remove();
  }
  function edge(a, b) { return $('.topo .edge[data-e="' + a + '|' + b + '"]') || $('.topo .edge[data-e="' + b + '|' + a + '"]'); }

  function drawRoute(hops) {
    var ov = $('#atk-overlay'); if (!ov) return;
    ov.textContent = '';
    var pts = hops.map(function (h) { return h.x + ',' + h.y; }).join(' ');
    var line = document.createElementNS(NS, 'polyline');
    line.setAttribute('points', pts); line.setAttribute('class', 'atk-route');
    ov.appendChild(line);
  }

  function tagFor(h) {
    if (h.state === 'blocked') return 'BLOCKED';
    if (h.state === 'contained') return 'ISOLATED';
    if (h.mitre) return h.mitre.id;
    return '';
  }

  // ---- impact panel
  function renderImpact(chain) {
    var badge = $('#atk-sev-badge');
    var empty = $('#atk-impact-empty'), body = $('#atk-impact-body');
    var imp = chain.impact;
    if (badge) { badge.textContent = (imp.severity === 'none' ? (chain.stopped ? 'contained' : 'idle') : imp.severity.toUpperCase()); badge.className = 'badge sev-badge sb-' + (imp.severity === 'none' ? (chain.stopped ? 'contained' : 'idle') : imp.severity); }
    if (!body) return;
    if (!imp.compromised.length && !chain.stopped) { if (empty) empty.hidden = false; body.hidden = true; return; }
    if (empty) empty.hidden = true; body.hidden = false;
    var head = $('#atk-impact-head');
    if (head) {
      if (chain.contained) head.textContent = 'Contained at ' + (imp.stoppedAt ? imp.stoppedAt.label : 'the firewall') + ' — ' + (imp.stoppedAt ? imp.stoppedAt.blockedBy : '') + '. Blast radius: ' + imp.compromised.length + ' node(s).';
      else if (imp.objective.reached) head.textContent = imp.compromisedCount + ' node(s) compromised — objective reached: ' + imp.crownJewel + '.';
      else head.textContent = imp.compromisedCount + ' node(s) compromised.';
    }
    var list = $('#atk-blast'); if (list) {
      list.textContent = '';
      imp.compromised.forEach(function (c) {
        var li = el('li', 'sev-' + (c.severity || 'medium'));
        li.appendChild(el('b', null, c.label));
        if (c.asset) li.appendChild(el('span', 'small muted', ' · ' + c.asset));
        var tech = el('div', 'small');
        if (c.mitre) tech.appendChild(el('span', 'badge b-info', c.mitre.id + ' ' + c.mitre.name));
        tech.appendChild(el('span', 'small', ' ' + (c.technique || '')));
        li.appendChild(tech);
        list.appendChild(li);
      });
    }
    var risk = $('#atk-risk'); if (risk) {
      risk.textContent = '';
      if (imp.atRisk.length) {
        risk.appendChild(el('div', 'eyebrow', 'Data / service at risk'));
        var ul = el('ul', 'ticks small');
        imp.atRisk.forEach(function (r) { ul.appendChild(el('li', null, r)); });
        risk.appendChild(ul);
      }
    }
  }

  function showRemedGroup(id) {
    var body = $('#atk-remed-body'), empty = $('#atk-remed-empty');
    if (!body) return;
    if (empty) empty.hidden = true; body.hidden = false;
    $$('.atk-remed-group').forEach(function (g) { g.hidden = g.getAttribute('data-chain') !== id; });
  }

  function paintStatic(chain) {
    clearMap();
    drawRoute(chain.hops);
    chain.hops.forEach(function (h, i) {
      var g = node(h.node); if (!g) return;
      g.classList.add('atk-' + h.state);
      var t = g.querySelector('.atk-tag'); if (t) t.textContent = tagFor(h);
      if (i > 0 && h.reached) { var e = edge(chain.hops[i - 1].node, h.node); if (e) e.classList.add('atk-lit'); }
      if (h.state === 'blocked' || h.state === 'contained') { var e2 = edge(chain.hops[i - 1] ? chain.hops[i - 1].node : h.node, h.node); if (e2) e2.classList.add('atk-blocked'); }
    });
    renderImpact(chain);
  }

  function animate(chain, onDone) {
    running = true;
    clearMap();
    drawRoute(chain.hops);
    var hops = chain.hops;
    var dot = document.createElementNS(NS, 'circle');
    dot.setAttribute('r', '9'); dot.setAttribute('class', 'atk-packet');
    dot.setAttribute('cx', hops[0].x); dot.setAttribute('cy', hops[0].y);
    svg.appendChild(dot);
    // start with an empty impact and fill as we reach compromised nodes
    var shown = { impact: { severity: 'none', compromised: [], compromisedCount: 0, atRisk: [], crownJewel: chain.impact.crownJewel, objective: chain.impact.objective, stoppedAt: chain.impact.stoppedAt }, stopped: false, contained: false };

    function applyHop(i) {
      var h = hops[i];
      var g = node(h.node);
      if (g) { g.classList.add('atk-' + h.state); var t = g.querySelector('.atk-tag'); if (t) t.textContent = tagFor(h); }
      if (i > 0 && h.reached) { var e = edge(hops[i - 1].node, h.node); if (e) e.classList.add('atk-lit'); }
      if (h.state === 'blocked' || h.state === 'contained') { var e2 = edge(hops[i - 1] ? hops[i - 1].node : h.node, h.node); if (e2) e2.classList.add('atk-blocked'); dot.setAttribute('class', 'atk-packet stopped'); }
      // grow the impact panel live from the real computed chain
      shown.impact.compromised = chain.impact.compromised.filter(function (c) { return hopIndex(chain, c.node) <= i; });
      shown.impact.compromisedCount = shown.impact.compromised.length;
      shown.impact.atRisk = shown.impact.compromised.filter(function (c) { return c.asset; }).map(function (c) { var hh = chain.hops.find(function (x) { return x.node === c.node; }); return hh && hh.risk; }).filter(Boolean);
      shown.impact.severity = worst(shown.impact.compromised);
      shown.stopped = (h.state === 'blocked' || h.state === 'contained');
      shown.contained = shown.stopped && !chain.impact.objective.reached;
      renderImpact(shown);
      var statusEl = $('#atk-status');
      if (statusEl) statusEl.textContent = h.label + (h.technique ? ' — ' + h.technique : '') + (h.mitre ? ' [' + h.mitre.id + ']' : '');
    }

    var i = 0;
    dot.setAttribute('cx', hops[0].x); dot.setAttribute('cy', hops[0].y);
    applyHop(0);
    function next() {
      if (i + 1 >= hops.length || !hops[i + 1].reached && (hops[i + 1].state === 'blocked' || hops[i + 1].state === 'contained')) {
        // still show the stop node
      }
      if (i + 1 >= hops.length) { finish(); return; }
      var from = hops[i], to = hops[i + 1];
      var e = edge(from.node, to.node); if (e) e.classList.add('atk-lit');
      moveDot(dot, from, to, function () { i += 1; applyHop(i); if (to.state === 'safe') { finish(); return; } next(); });
    }
    function finish() {
      running = false;
      renderImpact(chain);
      if (onDone) onDone();
    }
    setTimeout(next, 500);
  }

  function moveDot(dot, a, b, done) {
    var t0 = null, dur = 620;
    function frame(ts) {
      if (!t0) t0 = ts;
      var p = Math.min(1, (ts - t0) / dur);
      var e = p < 0.5 ? 2 * p * p : -1 + (4 - 2 * p) * p;
      dot.setAttribute('cx', a.x + (b.x - a.x) * e);
      dot.setAttribute('cy', a.y + (b.y - a.y) * e);
      if (p < 1) requestAnimationFrame(frame); else done();
    }
    requestAnimationFrame(frame);
  }
  function hopIndex(chain, nodeId) { for (var i = 0; i < chain.hops.length; i++) if (chain.hops[i].node === nodeId) return i; return 1e9; }
  function worst(list) { var r = { critical: 4, high: 3, medium: 2, low: 1 }, best = 'none', bv = 0; list.forEach(function (c) { var v = r[c.severity || 'medium'] || 0; if (v > bv) { bv = v; best = c.severity || 'medium'; } }); return best; }

  // ---- select a scenario (idle preview)
  function select(id, animateLaunch) {
    current = id;
    $$('.atk-scn').forEach(function (s) { s.classList.toggle('sel', s.getAttribute('data-chain') === id); });
    showRemedGroup(id);
    return K.post ? fetch('/staff/api/attack-path?chain=' + encodeURIComponent(id), { credentials: 'same-origin' })
      .then(function (r) { return r.json(); })
      .then(function (j) { if (j && j.ok) { if (animateLaunch) return j.chain; paintStatic(j.chain); } return j && j.chain; }) : null;
  }

  $$('.atk-scn').forEach(function (s) {
    s.addEventListener('click', function (e) {
      if (e.target.closest('summary') || e.target.closest('form')) return;
      select(s.getAttribute('data-chain'));
    });
  });

  // ---- launch (replays the IDS scenario -> real SOC alerts; animates the computed path)
  document.addEventListener('submit', function (e) {
    var f = e.target;
    if (f.getAttribute && f.getAttribute('data-attack')) {
      e.preventDefault();
      if (running) return;
      var id = f.elements.chain.value;
      current = id;
      $$('.atk-scn').forEach(function (s) { s.classList.toggle('sel', s.getAttribute('data-chain') === id); });
      showRemedGroup(id);
      K.post('/staff/network/attack/launch', { chain: id }).then(function (j) {
        if (!j.ok) return K.toast(j.error || 'Launch failed', 'err');
        K.toast('Attack launched: ' + j.chain.title, 'err');
        animate(j.chain);
      });
      return;
    }
    if (f.getAttribute && f.getAttribute('data-defend')) {
      e.preventDefault();
      var data = { chain: f.elements.chain.value, action: f.elements.action.value };
      K.post('/staff/network/defend', data).then(function (j) {
        if (!j.ok) return K.toast(j.error || 'Defence failed', 'err');
        K.toast(j.message || 'Applied', 'ok');
        paintStatic(j.chain);
        var statusEl = $('#atk-status');
        if (statusEl) statusEl.textContent = j.message;
      });
      return;
    }
  });

  // ---- live SOC stream: indicator + pulse on alerts (shows the feed is live, not canned)
  if (window.EventSource) {
    var dotLive = $('#atk-live-dot');
    var es = new EventSource('/staff/soc/stream');
    es.addEventListener('hello', function () { if (dotLive) dotLive.classList.add('live'); });
    es.onerror = function () { if (dotLive) dotLive.classList.remove('live'); };
    es.addEventListener('alert', function (ev) {
      try {
        var a = JSON.parse(ev.data);
        if (dotLive) { dotLive.classList.add('pulse'); setTimeout(function () { dotLive.classList.remove('pulse'); }, 600); }
        if ((a.severity === 'critical' || a.severity === 'high')) K.toast('SOC alert: ' + a.rule + ' [' + (a.mitre_id || '') + ']', 'err');
      } catch (x) { /* ignore */ }
    });
    es.addEventListener('block', function () { if (current) select(current); });
  }

  // initial idle preview
  if (current) select(current);
})();
