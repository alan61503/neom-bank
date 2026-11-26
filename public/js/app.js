// Neom Bank staff portal — shared client behaviour. Progressive enhancement only: every
// feature also works as a plain form post. Loaded as a same-origin file (CSP script-src 'self').
(function () {
  'use strict';
  var $ = function (s, r) { return (r || document).querySelector(s); };
  var $$ = function (s, r) { return Array.prototype.slice.call((r || document).querySelectorAll(s)); };
  var meta = $('meta[name="csrf-token"]');
  var csrf = meta ? meta.getAttribute('content') : '';

  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    return e;
  }

  // ---------------------------------------------------------------- toasts
  function toast(msg, type) {
    var box = $('#toasts');
    if (!box) return;
    var t = el('div', 'toast t-' + (type || 'ok'));
    t.setAttribute('role', 'status');
    t.appendChild(el('div', null, msg));
    var x = el('button', 'x', '×');
    x.setAttribute('aria-label', 'Dismiss');
    t.appendChild(x);
    box.appendChild(t);
    arm(t);
  }
  function arm(t) {
    var close = function () { t.classList.add('out'); setTimeout(function () { t.remove(); }, 300); };
    var x = $('.x', t);
    if (x) x.addEventListener('click', close);
    setTimeout(close, 7000);
  }
  $$('#toasts .toast').forEach(arm);

  // ---------------------------------------------------------------- JSON POST with CSRF header
  function post(url, data) {
    return fetch(url, {
      method: 'POST', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json', 'X-CSRF-Token': csrf },
      body: JSON.stringify(data || {}),
    }).then(function (r) {
      return r.json().catch(function () { return { ok: false, error: 'HTTP ' + r.status }; }).then(function (j) {
        if (!r.ok && j.ok !== false) j.ok = false;
        return j;
      });
    });
  }
  window.Kaveri = { csrf: csrf, post: post, toast: toast, el: el, $: $, $$: $$ };

  // ---------------------------------------------------------------- theme + nav
  var tbtn = $('#theme-toggle');
  if (tbtn) tbtn.addEventListener('click', function () {
    var cur = document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', cur);
    try { localStorage.setItem('kaveri-theme', cur); } catch (e) { /* ignore */ }
    toast(cur === 'dark' ? 'Dark theme on' : 'Light theme on', 'info');
  });
  var mbtn = $('#menu-btn');
  if (mbtn) mbtn.addEventListener('click', function () { document.body.classList.toggle('nav-open'); });

  // ---------------------------------------------------------------- presenter notes drawer
  var pbtn = $('#presenter-toggle');
  var pnotes = $('#presenter-notes');
  if (pbtn && !pnotes) { pbtn.hidden = true; }
  if (pbtn && pnotes) {
    var setPN = function (open) {
      pnotes.hidden = !open;
      document.body.classList.toggle('pn-open', open);
      pbtn.setAttribute('aria-pressed', open ? 'true' : 'false');
      pbtn.classList.toggle('btn-primary', open);
    };
    pbtn.addEventListener('click', function () { setPN(pnotes.hidden); });
    var pclose = $('#pn-close');
    if (pclose) pclose.addEventListener('click', function () { setPN(false); });
    document.addEventListener('keydown', function (e) { if (e.key === 'Escape' && !pnotes.hidden) setPN(false); });
    document.addEventListener('click', function (e) {
      if (!pnotes.hidden && !e.target.closest('#presenter-notes') && !e.target.closest('#presenter-toggle')) setPN(false);
    });
  }
  document.addEventListener('click', function (e) {
    if (document.body.classList.contains('nav-open') && !e.target.closest('.sidebar') && !e.target.closest('#menu-btn')) document.body.classList.remove('nav-open');
  });

  // confirm before destructive actions
  document.addEventListener('submit', function (e) {
    var f = e.target;
    var msg = f.getAttribute('data-confirm');
    if (msg && !window.confirm(msg)) e.preventDefault();
  });
  // auto-submit selects
  document.addEventListener('change', function (e) {
    var t = e.target;
    if (t.matches && t.matches('select.autosubmit') && t.form) t.form.submit();
  });
  // show / hide password
  $$('[data-toggle-pw]').forEach(function (b) {
    b.addEventListener('click', function () {
      var i = document.getElementById(b.getAttribute('data-toggle-pw'));
      if (i) i.type = i.type === 'password' ? 'text' : 'password';
    });
  });
  // copy to clipboard
  $$('[data-copy]').forEach(function (b) {
    b.addEventListener('click', function () {
      var src = document.getElementById(b.getAttribute('data-copy'));
      if (src && navigator.clipboard) navigator.clipboard.writeText(src.textContent).then(function () { toast('Copied', 'info'); });
    });
  });
  // fill inputs from a button (sample loaders)
  $$('[data-fill]').forEach(function (b) {
    b.addEventListener('click', function () {
      var target = document.getElementById(b.getAttribute('data-fill'));
      if (target) { target.value = b.getAttribute('data-value'); target.focus(); }
    });
  });

  // ---------------------------------------------------------------- live risk re-scoring preview
  function band(s) { return s >= 20 ? 'Critical' : s >= 10 ? 'High' : s >= 5 ? 'Medium' : 'Low'; }
  $$('form[data-rescore]').forEach(function (f) {
    var upd = function () {
      [['l', 'i', 'score-out'], ['rl', 'ri', 'rscore-out']].forEach(function (k) {
        var l = Number((f.elements[k[0]] || {}).value || 0);
        var i = Number((f.elements[k[1]] || {}).value || 0);
        var out = $('[data-' + k[2] + ']', f);
        if (!out) return;
        var s = l * i;
        out.textContent = l + ' × ' + i + ' = ' + s + ' ' + band(s);
        out.className = 'pill band-' + band(s).toLowerCase();
      });
    };
    f.addEventListener('input', upd);
    f.addEventListener('change', upd);
    upd();
  });

  // ---------------------------------------------------------------- countdowns (breach clocks)
  function fmt(ms) {
    var neg = ms < 0; var s = Math.floor(Math.abs(ms) / 1000);
    var h = Math.floor(s / 3600); var m = Math.floor((s % 3600) / 60); var ss = s % 60;
    return (neg ? 'OVERDUE ' : '') + h + 'h ' + (m < 10 ? '0' : '') + m + 'm ' + (ss < 10 ? '0' : '') + ss + 's';
  }
  var cds = $$('[data-deadline]');
  if (cds.length) {
    var tick = function () {
      var now = Date.now();
      cds.forEach(function (c) {
        if (c.getAttribute('data-done')) return;
        var left = Number(c.getAttribute('data-deadline')) - now;
        c.textContent = fmt(left);
        c.classList.toggle('warn', left < 0);
      });
    };
    tick();
    setInterval(tick, 1000);
  }

  // ---------------------------------------------------------------- what-if simulator
  var wf = $('#whatif');
  if (wf) {
    var recalc = function () {
      var ids = $$('input[name="c"]:checked', wf).map(function (i) { return i.value; });
      post('/staff/api/whatif', { controls: ids }).then(function (j) {
        if (!j.ok) return toast(j.error || 'What-if failed', 'err');
        var r = j.result;
        $('#wf-before').textContent = r.before;
        $('#wf-after').textContent = r.after;
        $('#wf-pct').textContent = '−' + r.reductionPct + '%';
        $('#wf-effort').textContent = r.effort;
        $('#wf-count').textContent = ids.length;
        ['Critical', 'High', 'Medium', 'Low'].forEach(function (b) { var e = $('#wf-band-' + b); if (e) e.textContent = r.bandsAfter[b]; });
        r.rows.forEach(function (row) {
          var tr = $('tr[data-risk="' + row.id + '"]');
          if (!tr) return;
          var cell = $('.wf-res', tr);
          cell.textContent = row.rl + '×' + row.ri + '=' + row.rscore + ' ' + row.rband;
          cell.className = 'pill wf-res band-' + row.rband.toLowerCase();
          $('.wf-by', tr).textContent = row.controls.join(', ') || '—';
          var d = row.score - row.rscore;
          var de = $('.wf-delta', tr);
          de.textContent = d ? '−' + d : '0';
          de.className = 'wf-delta ' + (d ? 'delta-down' : 'muted');
        });
        // keep the "save as board plan" form in sync with the live selection
        var save = $('#save-plan');
        if (save) {
          $$('input[name="c"]', save).forEach(function (i) { i.remove(); });
          ids.forEach(function (id) { var h = el('input'); h.type = 'hidden'; h.name = 'c'; h.value = id; save.insertBefore(h, save.firstChild); });
        }
      });
    };
    wf.addEventListener('change', recalc);
  }
})();
