// SQL-injection range: fire red-team payloads at the pre-release build, animate the request
// path (attacker -> firewall -> IDS -> WAF -> app -> database), show the exact SQL with the
// injected part highlighted and any leaked rows. Defence toggles post JSON and update in place.
// All DOM is built with textContent (no HTML injection).
(function () {
  'use strict';
  var K = window.Kaveri; if (!K) return;
  var $ = K.$, $$ = K.$$, el = K.el;
  var form = $('#attack-form'); if (!form) return;
  var out = $('#lab-result');
  var EP = { search: 'Branch & ATM locator', track: 'Transaction status', login: 'NetBanking sign-in' };
  var current = { endpoint: 'search', input: form.elements.input.value, password: '', label: 'UNION dump of customers' };
  var state = { blocked: !!$('[data-def="block"].on'), waf: !!$('[data-def="waf"].on'), build: $('[data-def="build"].on') ? 'patched' : 'vulnerable' };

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
    setNode('db', 'idle', 'customer data');
  }

  $$('[data-payload]').forEach(function (b) {
    b.addEventListener('click', function () {
      $$('[data-payload]').forEach(function (x) { x.classList.remove('btn-navy'); });
      b.classList.add('btn-navy');
      current = { endpoint: b.getAttribute('data-endpoint'), input: b.getAttribute('data-payload'), password: b.getAttribute('data-endpoint') === 'login' ? 'anything' : '', label: b.textContent.trim() };
      form.elements.endpoint.value = current.endpoint; form.elements.input.value = current.input; form.elements.password.value = current.password;
      var lp = $('#last-payload'); if (lp) lp.textContent = current.label;
      fire({ endpoint: current.endpoint, input: current.input, password: current.password, as: 'attacker' });
    });
  });
  var run = $('#run-attack');
  if (run) run.addEventListener('click', function () { fire({ endpoint: current.endpoint, input: current.input, password: current.password, as: 'attacker' }); });

  form.addEventListener('submit', function (e) {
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
    var lay = {};
    r.layers.forEach(function (l) { lay[l.layer.split(' ')[0]] = l; });
    var fw = lay.Firewall, ids = lay.IDS, waf = lay.WAF, app = lay.App;
    if (fw) steps.push(['firewall', fw.state === 'blocked' ? 'blocked' : 'pass', fw.state === 'blocked' ? 'dropped' : 'passed']);
    if (ids) steps.push(['ids', ids.state === 'alert' ? 'alert' : 'pass', ids.state === 'alert' ? 'alert raised' : 'no match']);
    if (waf) steps.push(['waf', waf.state === 'blocked' ? 'blocked' : (waf.state === 'off' ? 'off' : 'pass'), waf.state === 'blocked' ? '403 blocked' : (waf.state === 'off' ? 'off' : 'passed')]);
    if (app) {
      steps.push(['app', app.state === 'breached' ? 'breached' : 'safe', app.state === 'breached' ? 'injected' : 'parameterised']);
      steps.push(['db', r.leaked ? 'breached' : 'safe', r.leaked ? 'rows leaked' : 'protected']);
    }
    steps.forEach(function (s, k) { setTimeout(function () { setNode(s[0], s[1], s[2]); }, 220 * (k + 1)); });
    setTimeout(function () { render(r); }, 220 * (steps.length + 1));
  }

  function outcome(r) {
    var box = $('#outcome'); if (!box) return;
    box.textContent = '';
    var o = el('div', 'outcome ' + (r.leaked ? 'o-red' : 'o-blue'));
    o.appendChild(el('span', 'big', r.leaked ? (r.bypass ? 'AUTHENTICATION BYPASSED' : 'DATA LEAKED') : (r.blockedBy ? 'BLOCKED' : 'NO LEAK')));
    o.appendChild(el('span', 'small', EP[r.endpoint] + ' · ' + (r.blockedBy ? 'stopped by ' + r.blockedBy.toUpperCase() : r.build + ' build') +
      (r.rows && r.rows.length && r.leaked ? ' · ' + r.rows.length + ' row(s) exposed' : '')));
    box.appendChild(o);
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
    } else if (r.blockedBy) {
      out.appendChild(el('div', 'notice n-info', r.blockedBy === 'firewall' ? 'Dropped at the firewall: the request never reached the application.' : 'HTTP 403 from the WAF: the request never reached the application.'));
    }
    if (r.error) out.appendChild(el('div', 'notice n-err', (r.build === 'vulnerable' ? 'Database error returned to the attacker: ' : 'Generic error: ') + r.error));
    if (r.loggedIn) out.appendChild(el('div', r.bypass ? 'leak' : 'notice n-ok', (r.bypass ? 'Signed in without the password as ' : 'Signed in as ') + r.loggedIn.username + ' (' + r.loggedIn.role + ')'));
    if (r.rows && r.rows.length) {
      out.appendChild(el('h3', 'mt', r.rows.length + ' row(s) returned' + (r.leaked ? ' — leaked' : '')));
      var wrap = el('div', 'table-wrap' + (r.leaked ? ' leak' : ''));
      var t = el('table', 'tbl compact');
      var cols = Object.keys(r.rows[0]);
      var tr = el('tr'); cols.forEach(function (c) { tr.appendChild(el('th', null, c)); }); t.appendChild(tr);
      r.rows.forEach(function (row) { var sens = /@|[0-9a-f]{64}|\[INTERNAL\]|CREATE TABLE/.test(JSON.stringify(row)); var rr = el('tr', r.leaked && sens ? 'row-leak' : null); cols.forEach(function (c) { rr.appendChild(el('td', 'mono small', String(row[c]))); }); t.appendChild(rr); });
      wrap.appendChild(t); out.appendChild(wrap);
    } else if (r.sql && !r.error && !r.loggedIn) out.appendChild(el('div', 'empty', 'No rows returned.'));
    K.toast(r.leaked ? 'Attack succeeded: data leaked' : (r.blockedBy ? 'Blocked by the ' + r.blockedBy : 'No leak'), r.leaked ? 'err' : 'ok');
  }

  // ---- blue team toggles without a page reload
  $$('form[data-defence]').forEach(function (f) {
    f.addEventListener('submit', function (e) {
      e.preventDefault();
      var action = f.elements.action.value;
      K.post('/staff/lab/sqli/defence', { action: action }).then(function (j) {
        if (!j.ok) return K.toast(j.error || 'Action failed', 'err');
        if (action === 'block' || action === 'unblock') state.blocked = action === 'block';
        if (action === 'waf-on' || action === 'waf-off') state.waf = action === 'waf-on';
        if (action === 'patched' || action === 'vulnerable') state.build = action;
        if (action === 'reset') { state = { blocked: false, waf: false, build: 'vulnerable' }; }
        sync();
        idle();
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
  // keep the detection counter in step with the live alert list (filled by soc.js)
  var list = $('#lab-alerts'), cnt = $('#lab-count');
  if (list && cnt && window.MutationObserver) new MutationObserver(function () { cnt.textContent = String($$('.alert-card', list).length); }).observe(list, { childList: true });
})();
