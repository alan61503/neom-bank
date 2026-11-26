// Neom Bank net banking: small progressive enhancements. Everything works without
// JavaScript; this file only adds convenience. External file (strict CSP).
(function () {
  'use strict';
  function $(s, r) { return (r || document).querySelector(s); }
  function $$(s, r) { return Array.prototype.slice.call((r || document).querySelectorAll(s)); }
  function inr(rupees) { return '₹' + rupees.toLocaleString('en-IN', { minimumFractionDigits: 2, maximumFractionDigits: 2 }); }
  var MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

  document.addEventListener('DOMContentLoaded', function () {
    // ---- phone menu
    var mt = $('#menu-toggle'), app = $('#app');
    if (mt && app) mt.addEventListener('click', function () {
      var open = app.classList.toggle('menu-open');
      mt.setAttribute('aria-expanded', open ? 'true' : 'false');
    });

    // ---- forms: confirm, single submit
    $$('form[data-confirm]').forEach(function (f) {
      f.addEventListener('submit', function (e) { if (!window.confirm(f.getAttribute('data-confirm'))) e.preventDefault(); });
    });
    $$('form[data-busy]').forEach(function (f) {
      f.addEventListener('submit', function (e) {
        if (e.defaultPrevented) return;
        if (f.getAttribute('data-sent')) { e.preventDefault(); return; }
        f.setAttribute('data-sent', '1');
        $$('button[type=submit]', f).forEach(function (b) { b.classList.add('is-busy'); b.setAttribute('aria-disabled', 'true'); });
      });
    });
    $$('[data-print]').forEach(function (b) { b.addEventListener('click', function () { window.print(); }); });
    $$('[data-toggle-pw]').forEach(function (b) {
      b.addEventListener('click', function () {
        var i = document.getElementById(b.getAttribute('data-toggle-pw'));
        i.type = i.type === 'password' ? 'text' : 'password';
        b.setAttribute('aria-label', i.type === 'password' ? 'Show password' : 'Hide password');
      });
    });
    $$('[data-copy]').forEach(function (b) {
      b.addEventListener('click', function () {
        var t = document.getElementById(b.getAttribute('data-copy')).textContent.replace(/\s+/g, '');
        if (navigator.clipboard) navigator.clipboard.writeText(t).then(function () { b.textContent = 'Copied'; });
      });
    });
    $$('[data-nopaste]').forEach(function (i) { i.addEventListener('paste', function (e) { e.preventDefault(); }); });
    $$('.otp-input').forEach(function (i) { i.addEventListener('input', function () { i.value = i.value.replace(/\D/g, '').slice(0, 6); }); });
    $$('.upper').forEach(function (i) { i.addEventListener('input', function () { i.value = i.value.toUpperCase(); }); });
    $$('[data-amount-chips]').forEach(function (box) {
      var input = document.getElementById(box.getAttribute('data-amount-chips'));
      $$('[data-amt]', box).forEach(function (c) { c.addEventListener('click', function () { input.value = c.getAttribute('data-amt'); input.focus(); }); });
    });
    // quickpay: typing an amount selects "Other amount"
    $$('.pick-amt input').forEach(function (i) { i.addEventListener('focus', function () { var r = i.closest('.pick').querySelector('input[type=radio]'); if (r) r.checked = true; }); });

    // ---- add payee: Neom vs other bank
    var ks = $('[data-kind-switch]');
    if (ks) {
      var sync = function () {
        var other = $('input[name=kind]:checked', ks).value === 'OTHER';
        $$('[data-other-only]').forEach(function (el) { el.classList.toggle('hidden', !other); });
        var ifsc = $('#ifsc');
        if (!other && !ifsc.value) ifsc.value = 'NEOM0000';
        if (other && ifsc.value === 'NEOM0000') ifsc.value = '';
      };
      $$('input[name=kind]', ks).forEach(function (r) { r.addEventListener('change', sync); });
    }

    // ---- password policy hints
    var pol = $('[data-policy]');
    if (pol) {
      var list = document.getElementById(pol.getAttribute('data-policy'));
      var rules = { len: function (s) { return s.length >= 10; }, upper: function (s) { return /[A-Z]/.test(s); }, lower: function (s) { return /[a-z]/.test(s); },
        digit: function (s) { return /\d/.test(s); }, sym: function (s) { return /[^A-Za-z0-9]/.test(s); } };
      pol.addEventListener('input', function () {
        $$('[data-rule]', list).forEach(function (li) { li.classList.toggle('ok', rules[li.getAttribute('data-rule')](pol.value)); });
      });
    }

    // ---- FD booking preview (same maths as the server; the server's figure is final)
    var fd = $('[data-fd-form]');
    if (fd) {
      var slabs = JSON.parse(fd.getAttribute('data-slabs')), extra = Number(fd.getAttribute('data-senior'));
      var upd = function () {
        var p = Number(String($('#amount', fd).value).replace(/[,₹\s]/g, '')) || 0;
        var dEl = $('input[name=days]:checked', fd); var days = dEl ? Number(dEl.value) : 0;
        var bps = 0; slabs.forEach(function (s) { if (days >= s[0] && days <= s[1]) bps = s[2]; });
        if (bps) bps += extra;
        var r = bps / 10000;
        var m = days < 181 ? p * (1 + r * days / 365) : p * Math.pow(1 + r / 4, 4 * days / 365);
        var dt = new Date(Date.now() + days * 864e5);
        $('#fdp-mat').textContent = p >= 10000 && bps ? inr(Math.floor(m * 100) / 100) : '—';
        $('#fdp-int').textContent = p >= 10000 && bps ? '+' + inr(Math.floor((m - p) * 100) / 100) : '—';
        $('#fdp-rate').textContent = bps ? (bps / 100).toFixed(2) + '% p.a.' : '—';
        $('#fdp-date').textContent = days ? dt.getDate() + ' ' + MONTHS[dt.getMonth()] + ' ' + dt.getFullYear() : '—';
      };
      fd.addEventListener('input', upd); fd.addEventListener('change', upd); upd();
    }

    // ---- TOTP countdown ring
    var timers = $$('[data-totp-timer]');
    if (timers.length) {
      var tick = function () {
        var left = 30 - Math.floor(Date.now() / 1000) % 30;
        timers.forEach(function (t) {
          $('[data-left]', t).textContent = left;
          var fg = $('.ring-fg', t); if (fg) fg.setAttribute('stroke-dashoffset', String(50.3 * (1 - left / 30)));
        });
      };
      tick(); setInterval(tick, 1000);
    }

    // ---- idle warning (the server enforces the timeout; this only warns)
    var idle = Number(document.body.getAttribute('data-idle') || 0);
    var warn = $('#idle-warn');
    if (idle && warn) {
      var last = Date.now();
      var meta = document.querySelector('meta[name="csrf-token"]');
      setInterval(function () {
        var left = Math.round((last + idle * 1000 - Date.now()) / 1000);
        if (left <= 0) { window.location.href = '/netbanking/dashboard'; return; }
        if (left <= 60) { warn.hidden = false; $('#idle-left').textContent = left; }
      }, 1000);
      $('#idle-stay').addEventListener('click', function () {
        fetch('/netbanking/session/ping', { method: 'POST', credentials: 'same-origin',
          headers: { 'X-CSRF-Token': meta ? meta.content : '', Accept: 'application/json' } })
          .then(function (r) { if (r.ok) { last = Date.now(); warn.hidden = true; } else { window.location.href = '/netbanking/login'; } });
      });
    }
  });
})();
