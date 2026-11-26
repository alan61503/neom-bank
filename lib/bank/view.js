'use strict';
/*
 * Helpers handed to every Neom Bank template (public site and net banking):
 * icons from the shared sprite, money/date formatting and small server-side SVG
 * charts (no client libraries, CSP-safe: SVG presentation attributes only).
 */
const u = require('./util');
const rates = require('./rates');
const content = require('./content');

const esc = (s) => String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

/** <svg> referencing a symbol in /img/bank/icons.svg. name is always a literal from our templates. */
function ic(name, cls = '') {
  const n = String(name).replace(/[^a-z0-9-]/g, '');
  return `<svg class="ic${cls ? ` ${esc(cls)}` : ''}" aria-hidden="true" focusable="false"><use href="/img/bank/icons.svg#i-${n}"></use></svg>`;
}

const PALETTE = ['#0B2545', '#C9A227', '#1D4E89', '#6F8FB8', '#E3C766', '#A9B8CB'];

/** Donut chart for spending by category: [{label, value}] -> SVG string. */
function donut(parts, { size = 132, stroke = 20 } = {}) {
  const total = parts.reduce((s, p) => s + p.value, 0);
  const r = (size - stroke) / 2;
  const c = 2 * Math.PI * r;
  let off = 0;
  const segs = total ? parts.map((p, i) => {
    const len = (p.value / total) * c;
    const seg = `<circle cx="${size / 2}" cy="${size / 2}" r="${r}" fill="none" stroke="${PALETTE[i % PALETTE.length]}" stroke-width="${stroke}"
      stroke-dasharray="${Math.max(0, len - 1.5).toFixed(2)} ${(c - Math.max(0, len - 1.5)).toFixed(2)}" stroke-dashoffset="${(-off).toFixed(2)}" transform="rotate(-90 ${size / 2} ${size / 2})"/>`;
    off += len;
    return seg;
  }).join('') : '';
  return `<svg viewBox="0 0 ${size} ${size}" role="img" aria-label="Spending by category">
    <circle cx="${size / 2}" cy="${size / 2}" r="${r}" fill="none" stroke="#EEF2F7" stroke-width="${stroke}"/>${segs}
    <text x="50%" y="47%" text-anchor="middle" font-size="11" fill="#5B6878" font-family="system-ui, Segoe UI, sans-serif">Spent</text>
    <text x="50%" y="60%" text-anchor="middle" font-size="14" font-weight="700" fill="#0B2545" font-family="system-ui, Segoe UI, sans-serif">${esc(u.inr(total, { decimals: 0 }))}</text></svg>`;
}

/** Area/line chart of a balance series [{t, v}] (paise). */
function trend(points, { w = 600, h = 120, pad = 6, labels = true } = {}) {
  if (points.length < 2) return '';
  const vs = points.map((p) => p.v);
  const min = Math.min(...vs); const max = Math.max(...vs);
  const span = max - min || 1;
  const x = (i) => pad + (i * (w - 2 * pad)) / (points.length - 1);
  const y = (v) => pad + (h - 2 * pad - (labels ? 14 : 0)) * (1 - (v - min) / span);
  const line = points.map((p, i) => `${i ? 'L' : 'M'}${x(i).toFixed(1)} ${y(p.v).toFixed(1)}`).join(' ');
  const base = h - (labels ? 14 : 0) - pad;
  const area = `${line} L${x(points.length - 1).toFixed(1)} ${base} L${x(0).toFixed(1)} ${base} Z`;
  let lbl = '';
  if (labels) {
    const idx = [0, Math.floor((points.length - 1) / 2), points.length - 1];
    lbl = idx.map((i, k) => `<text x="${x(i).toFixed(1)}" y="${h - 2}" font-size="10.5" fill="#5B6878" text-anchor="${['start', 'middle', 'end'][k]}" font-family="system-ui, Segoe UI, sans-serif">${esc(u.fmtDate(points[i].t).slice(0, 6))}</text>`).join('');
  }
  const last = points[points.length - 1];
  return `<svg viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" role="img" aria-label="Balance trend">
    <path d="${area}" fill="#C9A227" fill-opacity=".12"/><path d="${line}" fill="none" stroke="#0B2545" stroke-width="2" vector-effect="non-scaling-stroke"/>
    <circle cx="${x(points.length - 1).toFixed(1)}" cy="${y(last.v).toFixed(1)}" r="3.5" fill="#C9A227"/>${lbl}</svg>`;
}

/** Tiny sparkline for account tiles (white on navy). */
function spark(values, { w = 120, h = 40 } = {}) {
  if (values.length < 2) return '';
  const min = Math.min(...values); const max = Math.max(...values); const span = max - min || 1;
  const pts = values.map((v, i) => `${((i * w) / (values.length - 1)).toFixed(1)},${(3 + (h - 6) * (1 - (v - min) / span)).toFixed(1)}`).join(' ');
  return `<svg class="spark" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" aria-hidden="true"><polyline points="${pts}" fill="none" stroke="#E9D58F" stroke-width="1.6" vector-effect="non-scaling-stroke"/></svg>`;
}

/** A horizontal fill bar (0..1) drawn as SVG so no inline style is needed. */
function fill(frac, color = '#0B2545', h = 10) {
  const f = Math.max(0, Math.min(1, frac || 0));
  return `<svg viewBox="0 0 100 ${h}" preserveAspectRatio="none" aria-hidden="true"><rect width="${(f * 100).toFixed(2)}" height="${h}" rx="${h / 2}" fill="${color}"/></svg>`;
}

/** Friendly title for a statement narration ("UPI/DR/4328…/Spice Route Kitchen" -> "Spice Route Kitchen"). */
function txTitle(narration) {
  const n = String(narration || '');
  const p = n.split('/');
  const tc = (s) => String(s || '').toLowerCase().replace(/\b[a-z]/g, (c) => c.toUpperCase()).replace(/\b(Pvt|Ltd|Llp|Co)\b/g, (w) => w);
  const h = p[0];
  if (h === 'UPI') return p[3] || n;
  if (h === 'POS') return tc(p[1]);
  if (h === 'IMPS' || h === 'NEFT') return /^RENT/.test(p[2] || '') ? `Rent · ${tc(p[3])}` : tc(p[2]);
  if (h === 'NEFT CR') return tc(p[2]);
  if (h === 'PENSION CR') return 'Pension credit';
  if (h === 'IFT') return /^(To|From) /.test(p[2] || '') ? `Transfer ${p[2].replace(/^To/, 'to').replace(/^From/, 'from')}` : p[2] || n;
  if (h === 'BILLPAY') return p[2] || 'Bill payment';
  if (h === 'CC PAYMENT') return 'Credit card payment';
  if (h === 'ATM WDL') return `Cash withdrawal · ${tc(String(p[1] || '').replace('NEOM ATM ', ''))}`;
  if (h === 'FD BOOKED') return `Fixed deposit ${p[1] || ''}`;
  if (h === 'FD PREMATURE CLOSURE') return `FD closed early ${p[1] || ''}`;
  if (/^SB INTEREST/.test(h)) return 'Savings interest';
  if (/^BALANCE/.test(h)) return 'Balance brought forward';
  if (/^GST CHALLAN/.test(h)) return 'GST payment';
  return n;
}

const initials = (name) => String(name || '').split(/\s+/).filter(Boolean).slice(0, 2).map((w) => w[0].toUpperCase()).join('');

const helpers = {
  ic, inr: u.inr, pct: rates.pct, fmtDate: u.fmtDate, fmtDateTime: u.fmtDateTime, fmtTime: u.fmtTime, BANK: u.BANK, NAVMENU: content.NAV,
  maskAccount: u.maskAccount, maskCard: u.maskCard, donut, trend, spark, fill, initials, txTitle, PALETTE, rates,
};

module.exports = { ...helpers, helpers, esc };
