// Red vs Blue scoreboard and live funnels: poll a JSON endpoint and update counters,
// bar widths (set from data-w, never inline style attributes) and defence states.
(function () {
  'use strict';
  var K = window.Kaveri; if (!K) return;
  var $$ = K.$$;

  function get(obj, path) { return path.split('.').reduce(function (o, k) { return o == null ? o : o[k]; }, obj); }
  function widths(root) {
    $$('[data-w]', root).forEach(function (e) { e.style.width = Math.max(0, Math.min(100, Number(e.getAttribute('data-w')) || 0)) + '%'; });
  }
  function bars(root, data) {
    $$('[data-bar]', root).forEach(function (e) {
      var v = Number(get(data, e.getAttribute('data-bar'))) || 0;
      var of = Number(get(data, e.getAttribute('data-of'))) || 0;
      e.style.width = (of ? Math.round((v / of) * 100) : 0) + '%';
    });
  }
  function counters(root, data) {
    $$('[data-k]', root).forEach(function (e) {
      var v = get(data, e.getAttribute('data-k'));
      if (v == null) return;
      if (String(v) !== e.textContent) {
        e.textContent = String(v);
        var cell = e.closest('.cell'); if (cell) { cell.classList.remove('flash'); void cell.offsetWidth; cell.classList.add('flash'); }
      }
    });
  }
  window.NeomLive = { widths: widths, bars: bars, counters: counters, get: get };
  widths(document);

  // ---- scoreboard on /staff/attack (and anywhere with data-score-url)
  var sb = document.querySelector('[data-score-url]');
  if (sb) {
    var url = sb.getAttribute('data-score-url');
    var tick = function () {
      fetch(url, { credentials: 'same-origin', headers: { Accept: 'application/json' } }).then(function (r) { return r.json(); }).then(function (j) {
        if (!j || !j.ok) return;
        counters(document, j);
        bars(document, j);
        var def = j.defences || {};
        $$('[data-def]').forEach(function (e) {
          var k = e.getAttribute('data-def'); var v = def[k];
          if (k === 'phishControls') { e.textContent = v ? 'ON' : 'OFF'; e.className = 'state ' + (v ? 'on' : 'off'); var d0 = e.closest('.defence'); if (d0) d0.className = 'defence ' + (v ? 'on' : 'off'); }
          else if (k === 'sqliWaf') e.textContent = v ? 'on' : 'off';
          else if (k === 'attackerBlocked') e.textContent = v ? 'blocked' : 'allowed';
          else if (v != null) e.textContent = String(v);
        });
        var oa = document.getElementById('open-alerts'); if (oa) oa.textContent = j.openAlerts;
        var at = document.getElementById('score-at'); if (at) at.textContent = 'updated ' + new Date().toLocaleTimeString();
      }).catch(function () { /* next tick */ });
    };
    tick();
    setInterval(tick, 2000);
  }

  // ---- live phishing funnel (campaign dashboard and phishing page)
  var fn = document.querySelector('[data-funnel-url]');
  if (fn) {
    var furl = fn.getAttribute('data-funnel-url');
    var ftick = function () {
      fetch(furl, { credentials: 'same-origin', headers: { Accept: 'application/json' } }).then(function (r) { return r.json(); }).then(function (j) {
        if (!j || !j.ok) return;
        counters(fn, j);
        $$('.fstep [data-k]', fn).forEach(function (e) {
          var v = Number(get(j, e.getAttribute('data-k'))) || 0; var st = e.parentNode;
          var good = /reported/.test(e.getAttribute('data-k'));
          st.classList.toggle('f-hit', v > 0 && !good); st.classList.toggle('f-ok', v > 0 && good);
        });
        $$('[data-fk]', fn).forEach(function (e) {
          var v = Number(get(j, e.getAttribute('data-fk'))) || 0;
          var sent = Number(j.f.sent) || 0;
          e.style.width = (sent ? Math.round((v / sent) * 100) : 0) + '%';
        });
      }).catch(function () { /* next tick */ });
    };
    $$('[data-fk]', fn).forEach(function (e) { e.style.width = (Number(e.getAttribute('data-w')) || 0) + '%'; });
    setInterval(ftick, 2000);
  }
})();
