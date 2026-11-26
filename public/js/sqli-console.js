// SQL-injection LIVE DATABASE console. Drives the whole /staff/lab/sqli page:
//  - fires red-team payloads at the pre-release build and animates the request path
//    (attacker -> firewall -> IDS -> WAF -> app -> database);
//  - shows the EXACT SQL with the injected part highlighted, the real leaked rows, and a
//    before -> after (what the query was supposed to return vs what it actually returned);
//  - re-reads the live sandbox tables after every request and flashes the exact rows the
//    attack pulled out, proving it hit THIS database (and that the rows survive intact);
//  - runs the professor's own read-only SELECT against the sandbox.
// All DOM is built with textContent (no HTML injection). CSP: same-origin file only.
(function () {
  'use strict';
  var K = window.Kaveri; if (!K) return;
  var $ = K.$, $$ = K.$$, el = K.el;
  if (!$('#pipeline')) return;
  var out = $('#lab-result');
  var EP = { search: 'Branch & ATM locator', track: 'Transaction status', login: 'NetBanking sign-in' };
  var form = $('#attack-form');
  var current = { endpoint: 'search', input: form ? form.elements.input.value : '', password: '', label: 'UNION dump of customers' };
  var state = { blocked: !!$('[data-def="block"].on'), waf: !!$('[data-def="waf"].on'), build: $('[data-def="build"].on') ? 'patched' : 'vulnerable' };

  // ---------------------------------------------------------------- pipeline
  function setNode(id, st, sub) {
    var n = $('[data-node="' + id + '"]'); if (!n) return;
    n.className = 'pnode st-' + st;
    var s = $('.pstate', n); if (s && sub != null) s.textContent = sub;
  }
  function idle() {
    setNode('firewall', 'idle', state.blocked ? 'block rule' : 'open');
    setNode('ids', 'idle', 'watching');
    setNode('waf', state.waf ? 'idle' : 'off', state.waf ? 'rule on' : 'off');
    setNode('app', 'idle', state.build);
    setNode('db', 'idle', 'live rows');
  }

  // ---------------------------------------------------------------- live DB panel
  function renderLiveDb(snapshot) {
    var host = $('#live-db'); if (!host || !snapshot) return;
    host.textContent = '';
    snapshot.forEach(function (t) {
      var box = el('div', 'db-table'); box.setAttribute('data-table', t.name);
      var head = el('div', 'db-table-head');
      head.appendChild(el('b', 'mono', t.name));
      head.appendChild(el('span', 'badge b-info', t.count + ' rows'));
      box.appendChild(head);
      var wrap = el('div', 'table-wrap');
      var table = el('table', 'tbl compact');
      var thead = el('thead'); var htr = el('tr');
      t.cols.forEach(function (c) { htr.appendChild(el('th', t.sensitive.indexOf(c) >= 0 ? 'sens' : null, c)); });
      thead.appendChild(htr); table.appendChild(thead);
      var tb = el('tbody');
      t.rows.forEach(function (row) {
        var tr = el('tr', (t.flag && row[t.flag]) ? 'row-internal' : null);
        tr.setAttribute('data-row-key', t.name + ':' + row.id);
        t.cols.forEach(function (c) { tr.appendChild(el('td', 'mono small' + (t.sensitive.indexOf(c) >= 0 ? ' sens' : ''), String(row[c]))); });
        tb.appendChild(tr);
      });
      table.appendChild(tb); wrap.appendChild(table); box.appendChild(wrap); host.appendChild(box);
    });
  }
  function refreshLiveDb(leakedRows) {
    return K.post ? fetchJson('/staff/api/sqli/data').then(function (j) {
      if (j && j.ok) { renderLiveDb(j.snapshot); if (leakedRows && leakedRows.length) highlightLeak(leakedRows); }
    }) : null;
  }
  function fetchJson(url) {
    return fetch(url, { credentials: 'same-origin', headers: { Accept: 'application/json' } }).then(function (r) { return r.json().catch(function () { return { ok: false }; }); });
  }
  // Flash the exact live rows whose values appear in what the attack leaked.
  function highlightLeak(rows) {
    var vals = {};
    rows.forEach(function (row) { Object.keys(row).forEach(function (k) { var v = String(row[k]); if (v.length >= 5) vals[v] = true; }); });
    $$('#live-db tbody tr').forEach(function (tr) {
      var hit = $$('td', tr).some(function (td) { return vals[td.textContent]; });
      if (hit) tr.classList.add('row-hit');
    });
  }

  // ---------------------------------------------------------------- attacks
  $$('[data-payload]').forEach(function (b) {
    b.addEventListener('click', function () {
      $$('[data-payload]').forEach(function (x) { x.classList.remove('btn-navy'); });
      b.classList.add('btn-navy');
      current = { endpoint: b.getAttribute('data-endpoint'), input: b.getAttribute('data-payload'), password: b.getAttribute('data-endpoint') === 'login' ? 'anything' : '', label: b.textContent.trim() };
      if (form) { form.elements.endpoint.value = current.endpoint; form.elements.input.value = current.input; form.elements.password.value = current.password; }
      var lp = $('#last-payload'); if (lp) lp.textContent = current.label;
      fire({ endpoint: current.endpoint, input: current.input, password: current.password, as: 'attacker' });
    });
  });
  var run = $('#run-attack');
  if (run) run.addEventListener('click', function () { fire({ endpoint: current.endpoint, input: current.input, password: current.password, as: 'attacker' }); });
  if (form) form.addEventListener('submit', function (e) {
    e.preventDefault();
    current = { endpoint: form.elements.endpoint.value, input: form.elements.input.value, password: form.elements.password.value, label: 'custom request' };
    fire({ endpoint: current.endpoint, input: current.input, password: current.password, as: form.elements.as.value });
  });

  function fire(data) {
    idle();
    setNode('attacker', 'attacker', data.as === 'customer' ? 'customer' : 'sending');
    K.post('/staff/api/store/request', data).then(function (j) {
      if (!j.ok) return K.toast(j.error || 'Request failed', 'err');
      animate(j.result);
    });
  }
  function animate(r) {
    var steps = [];
    var lay = {}; r.layers.forEach(function (l) { lay[l.layer.split(' ')[0]] = l; });
    var fw = lay.Firewall, id = lay.IDS, wf = lay.WAF, ap = lay.App;
    if (fw) steps.push(['firewall', fw.state === 'blocked' ? 'blocked' : 'pass', fw.state === 'blocked' ? 'dropped' : 'passed']);
    if (id) steps.push(['ids', id.state === 'alert' ? 'alert' : 'pass', id.state === 'alert' ? 'alert raised' : 'no match']);
    if (wf) steps.push(['waf', wf.state === 'blocked' ? 'blocked' : (wf.state === 'off' ? 'off' : 'pass'), wf.state === 'blocked' ? '403 blocked' : (wf.state === 'off' ? 'off' : 'passed')]);
    if (ap) {
      steps.push(['app', ap.state === 'breached' ? 'breached' : 'safe', ap.state === 'breached' ? 'injected' : 'parameterised']);
      steps.push(['db', r.leaked ? 'breached' : 'safe', r.leaked ? 'rows leaked' : 'intact']);
    }
    steps.forEach(function (s, k) { setTimeout(function () { setNode(s[0], s[1], s[2]); }, 220 * (k + 1)); });
    setTimeout(function () { render(r); refreshLiveDb(r.leaked ? r.rows : null); }, 220 * (steps.length + 1));
  }

  function outcome(r) {
    var box = $('#outcome'); if (!box) return;
    box.textContent = '';
    var o = el('div', 'outcome ' + (r.leaked ? 'o-red' : 'o-blue'));
    var svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg'); svg.setAttribute('class', 'ic');
    var use = document.createElementNS('http://www.w3.org/2000/svg', 'use'); use.setAttribute('href', '/img/icons.svg#' + (r.leaked ? 'alarm' : 'shield')); svg.appendChild(use); o.appendChild(svg);
    o.appendChild(el('span', 'big', r.leaked ? (r.bypass ? 'AUTHENTICATION BYPASSED' : 'DATA LEAKED') : (r.blockedBy ? 'BLOCKED' : 'NO LEAK')));
    o.appendChild(el('span', 'small', EP[r.endpoint] + ' · ' + (r.blockedBy ? 'stopped by ' + r.blockedBy.toUpperCase() : r.build + ' build') +
      (r.rows && r.rows.length && r.leaked ? ' · ' + r.rows.length + ' row(s) exposed' : '')));
    box.appendChild(o);
  }

  function beforeAfter(r) {
    var wrap = el('div', 'ba mt');
    var before = el('div', 'ba-col ba-before');
    before.appendChild(el('div', 'ba-head', 'Supposed to return'));
    var bn = r.intended && r.intended.loggedIn ? 'sign-in as ' + r.intended.loggedIn.username
      : (r.intended && r.intended.rejected ? 'input rejected (bad format)' : ((r.intended ? r.intended.count : 0) + ' row(s)'));
    before.appendChild(el('div', 'ba-note', bn));
    wrap.appendChild(before);
    wrap.appendChild(el('div', 'ba-arrow', '→'));
    var after = el('div', 'ba-col ba-after' + (r.leaked ? ' hit' : ''));
    after.appendChild(el('div', 'ba-head', 'Actually returned'));
    var an = r.bypass ? 'signed in with NO password' : (r.error ? 'raw database error' : (r.rows ? r.rows.length : 0) + ' row(s)');
    after.appendChild(el('div', 'ba-note', an));
    wrap.appendChild(after);
    return wrap;
  }

  function render(r) {
    outcome(r);
    out.textContent = '';
    if (r.sql) {
      out.appendChild(el('h3', null, 'SQL the server executed'));
      var cb = el('div', 'codebox');
      var idx = r.input ? r.sql.indexOf(r.input) : -1;
      if (idx >= 0 && r.build === 'vulnerable') {
        cb.appendChild(document.createTextNode(r.sql.slice(0, idx)));
        cb.appendChild(el('span', 'hl', r.input));
        cb.appendChild(document.createTextNode(r.sql.slice(idx + r.input.length)));
      } else cb.textContent = r.sql;
      out.appendChild(cb);
      if (r.params) out.appendChild(el('div', 'codebox', 'bound parameters: ' + JSON.stringify(r.params) + '   (data, never SQL)'));
      out.appendChild(beforeAfter(r));
    } else if (r.blockedBy) {
      out.appendChild(el('div', 'notice n-info', r.blockedBy === 'firewall' ? 'Dropped at the firewall: the request never reached the application.' : 'HTTP 403 from the WAF: the request never reached the application.'));
    }
    if (r.error) out.appendChild(el('div', 'notice n-err', (r.build === 'vulnerable' ? 'Database error returned to the attacker: ' : 'Generic error: ') + r.error));
    if (r.loggedIn) out.appendChild(el('div', r.bypass ? 'leak' : 'notice n-ok', (r.bypass ? 'Signed in without the password as ' : 'Signed in as ') + r.loggedIn.username + ' (' + r.loggedIn.role + ')'));
    if (r.rows && r.rows.length) {
      out.appendChild(el('h3', 'mt', r.rows.length + ' row(s) returned' + (r.leaked ? ' — leaked' : '')));
      out.appendChild(rowsTable(r.rows, r.leaked));
    } else if (r.sql && !r.error && !r.loggedIn) out.appendChild(el('div', 'empty', 'No rows returned.'));
    K.toast(r.leaked ? 'Attack succeeded: data leaked' : (r.blockedBy ? 'Blocked by the ' + r.blockedBy : 'No leak'), r.leaked ? 'err' : 'ok');
  }

  function rowsTable(rows, leak) {
    var wrap = el('div', 'table-wrap' + (leak ? ' leak' : ''));
    var t = el('table', 'tbl compact');
    var cols = Object.keys(rows[0]);
    var thead = el('thead'); var tr = el('tr'); cols.forEach(function (c) { tr.appendChild(el('th', null, c)); }); thead.appendChild(tr); t.appendChild(thead);
    var tb = el('tbody');
    rows.forEach(function (row) {
      var sens = /@|[0-9a-f]{64}|\[INTERNAL\]|CREATE TABLE/.test(JSON.stringify(row));
      var rr = el('tr', leak && sens ? 'row-leak' : null);
      cols.forEach(function (c) { rr.appendChild(el('td', 'mono small', String(row[c]))); });
      tb.appendChild(rr);
    });
    t.appendChild(tb); wrap.appendChild(t); return wrap;
  }

  // ---------------------------------------------------------------- blue team toggles
  $$('form[data-defence]').forEach(function (f) {
    f.addEventListener('submit', function (e) {
      e.preventDefault();
      var action = f.elements.action.value;
      K.post('/staff/lab/sqli/defence', { action: action }).then(function (j) {
        if (!j.ok) return K.toast(j.error || 'Action failed', 'err');
        if (action === 'block' || action === 'unblock') state.blocked = action === 'block';
        if (action === 'waf-on' || action === 'waf-off') state.waf = action === 'waf-on';
        if (action === 'patched' || action === 'vulnerable') state.build = action;
        if (action === 'reset') state = { blocked: false, waf: false, build: 'vulnerable' };
        sync(); idle(); refreshLiveDb(null);
        K.toast(j.message + ' Run the same attack again.', 'info');
      });
    });
  });
  function sync() {
    var bn = $('#build-name'); if (bn) bn.textContent = state.build;
    [['block', state.blocked, 'unblock', 'block', 'Turn off', 'Turn on'], ['waf', state.waf, 'waf-off', 'waf-on', 'Turn off', 'Turn on'],
      ['build', state.build === 'patched', 'vulnerable', 'patched', 'Roll back', 'Deploy']].forEach(function (d) {
      var row = $('[data-def="' + d[0] + '"]'); if (!row) return;
      row.className = 'defence ' + (d[1] ? 'on' : 'off');
      var f = $('form', row); f.elements.action.value = d[1] ? d[2] : d[3];
      var b = $('button', f); b.textContent = d[1] ? d[4] : d[5]; b.className = 'btn btn-sm ' + (d[1] ? '' : 'btn-blue');
    });
  }

  // ---------------------------------------------------------------- read-only query console
  var qbox = $('#qbox'), runQ = $('#run-query'), qres = $('#query-result'), qmeta = $('#query-meta');
  $$('[data-query]').forEach(function (c) { c.addEventListener('click', function () { if (qbox) { qbox.value = c.getAttribute('data-query'); runQuery(); } }); });
  if (runQ) runQ.addEventListener('click', runQuery);
  if (qbox) qbox.addEventListener('keydown', function (e) { if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') { e.preventDefault(); runQuery(); } });
  function runQuery() {
    if (!qbox) return;
    K.post('/staff/api/sqli/query', { sql: qbox.value }).then(function (j) {
      var r = j && j.result; if (!r) return K.toast('Query failed', 'err');
      qres.textContent = '';
      if (!r.ok) {
        qres.appendChild(el('div', 'notice n-err', r.error));
        if (qmeta) qmeta.textContent = 'refused';
        return;
      }
      if (qmeta) qmeta.textContent = r.rowCount + ' row(s) in ' + r.ms + ' ms' + (r.capped ? ' (showing first 200)' : '');
      if (!r.rows.length) { qres.appendChild(el('div', 'empty', 'Query ran — 0 rows.')); return; }
      qres.appendChild(rowsTable(r.rows, false));
    });
  }

  // keep the detection counter in step with the live alert list (filled by soc.js)
  var list = $('#lab-alerts'), cnt = $('#lab-count');
  if (list && cnt && window.MutationObserver) new MutationObserver(function () { cnt.textContent = String($$('.alert-card', list).length); }).observe(list, { childList: true });
})();
