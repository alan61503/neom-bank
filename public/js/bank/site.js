// Neom Bank public site: mobile menu, FD and EMI calculators, branch search.
// Loaded as an external file (strict CSP: no inline script). Same maths as lib/bank/rates.js.
(function () {
  'use strict';
  function $(s, r) { return (r || document).querySelector(s); }
  function inr(rupees) { return '₹' + Math.round(rupees).toLocaleString('en-IN'); }

  document.addEventListener('DOMContentLoaded', function () {
    // ---- mobile menu
    var head = $('#sitehead');
    var tog = $('#navtoggle');
    if (head && tog) {
      tog.addEventListener('click', function () {
        var open = head.classList.toggle('open');
        tog.setAttribute('aria-expanded', open ? 'true' : 'false');
      });
    }

    // ---- FD calculator
    var fd = $('[data-calc="fd"]');
    if (fd) {
      var slabs = JSON.parse(fd.getAttribute('data-slabs'));
      var senior = Number(fd.getAttribute('data-senior'));
      var amt = $('#fd-amt', fd), days = $('#fd-days', fd), sen = $('#fd-senior', fd);
      var tenures = JSON.parse(days.getAttribute('data-tenures'));
      var calcFd = function () {
        var p = Number(amt.value);
        var t = tenures[Number(days.value)];
        var bps = 0;
        slabs.forEach(function (s) { if (t.days >= s[0] && t.days <= s[1]) bps = s[2]; });
        if (sen.checked) bps += senior;
        var r = bps / 10000;
        var m = t.days < 181 ? p * (1 + r * t.days / 365) : p * Math.pow(1 + r / 4, 4 * t.days / 365);
        $('#fd-amt-out', fd).textContent = inr(p);
        $('#fd-days-out', fd).textContent = t.label;
        $('#fd-mat', fd).textContent = inr(m);
        $('#fd-p', fd).textContent = inr(p);
        $('#fd-i', fd).textContent = inr(m - p);
        $('#fd-r', fd).textContent = (bps / 100).toFixed(2) + '% p.a.';
        $('#fd-split', fd).setAttribute('width', String(Math.max(1, 100 * p / m)));
      };
      [amt, days, sen].forEach(function (el) { el.addEventListener('input', calcFd); el.addEventListener('change', calcFd); });
      calcFd();
    }

    // ---- EMI calculator
    var emi = $('[data-calc="emi"]');
    if (emi) {
      var loans = JSON.parse(emi.getAttribute('data-loans'));
      var type = $('#emi-type', emi), a = $('#emi-amt', emi), rt = $('#emi-rate', emi), y = $('#emi-yrs', emi);
      var calcEmi = function () {
        var P = Number(a.value), bps = Number(rt.value), n = Number(y.value) * 12;
        var r = bps / 10000 / 12;
        var e = r ? P * r * Math.pow(1 + r, n) / (Math.pow(1 + r, n) - 1) : P / n;
        $('#emi-amt-out', emi).textContent = inr(P);
        $('#emi-rate-out', emi).textContent = (bps / 100).toFixed(2) + '%';
        $('#emi-yrs-out', emi).textContent = y.value + (y.value === '1' ? ' year' : ' years');
        $('#emi-out', emi).textContent = inr(e);
        $('#emi-p', emi).textContent = inr(P);
        $('#emi-i', emi).textContent = inr(e * n - P);
        $('#emi-t', emi).textContent = inr(e * n);
        $('#emi-split', emi).setAttribute('width', String(Math.max(1, 100 * P / (e * n))));
      };
      type.addEventListener('change', function () {
        loans.forEach(function (l) {
          if (l[0] === type.value) { rt.value = l[2]; y.max = l[3]; if (Number(y.value) > l[3]) y.value = l[3]; }
        });
        calcEmi();
      });
      [a, rt, y].forEach(function (el) { el.addEventListener('input', calcEmi); });
      if (location.hash && ['#personal', '#car', '#home'].indexOf(location.hash) >= 0) { type.value = location.hash.slice(1); type.dispatchEvent(new Event('change')); }
      calcEmi();
    }

    // ---- branch search
    var q = $('#branch-q');
    if (q) {
      q.addEventListener('input', function () {
        var s = q.value.trim().toLowerCase();
        var shown = 0;
        document.querySelectorAll('[data-branch]').forEach(function (b) {
          var hit = !s || b.getAttribute('data-branch').indexOf(s) >= 0;
          b.classList.toggle('hidden', !hit);
          if (hit) shown++;
        });
        $('#branch-none').classList.toggle('hidden', shown > 0);
      });
    }
  });
})();
