'use strict';
/*
 * svg.js — tiny server-side SVG chart helpers. Colours come from CSS classes
 * (so light/dark themes work and no inline style attributes are needed under
 * the strict CSP). All text is escaped.
 */

function esc(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

/** Donut chart. segments: [{label, value, cls}] */
function donut(segments, { size = 150, thickness = 22, center = '', sub = '' } = {}) {
  const total = segments.reduce((a, s) => a + s.value, 0);
  const r = (size - thickness) / 2;
  const c = 2 * Math.PI * r;
  let offset = 0;
  const arcs = segments.filter((s) => s.value > 0).map((s) => {
    const len = total ? (s.value / total) * c : 0;
    const el = `<circle class="donut-seg ${esc(s.cls)}" r="${r}" cx="${size / 2}" cy="${size / 2}" fill="none" stroke-width="${thickness}" stroke-dasharray="${len.toFixed(2)} ${(c - len).toFixed(2)}" stroke-dashoffset="${(-offset).toFixed(2)}"><title>${esc(s.label)}: ${s.value}</title></circle>`;
    offset += len;
    return el;
  }).join('');
  return `<svg class="chart donut" viewBox="0 0 ${size} ${size}" width="${size}" height="${size}" role="img" aria-label="${esc(segments.map((s) => `${s.label} ${s.value}`).join(', '))}">
<circle class="donut-track" r="${r}" cx="${size / 2}" cy="${size / 2}" fill="none" stroke-width="${thickness}"/>
<g transform="rotate(-90 ${size / 2} ${size / 2})">${arcs}</g>
<text class="donut-num" x="50%" y="${size / 2 + 2}" text-anchor="middle">${esc(center)}</text>
<text class="donut-sub" x="50%" y="${size / 2 + 20}" text-anchor="middle">${esc(sub)}</text></svg>`;
}

/** Semicircle gauge, value 0..100. */
function gauge(value, { label = '', size = 180 } = {}) {
  const v = Math.max(0, Math.min(100, Number(value) || 0));
  const r = size / 2 - 14;
  const cx = size / 2;
  const cy = size / 2 + 4;
  const c = Math.PI * r;
  const len = (v / 100) * c;
  const cls = v >= 80 ? 'g-good' : v >= 50 ? 'g-fair' : 'g-poor';
  const d = `M ${cx - r} ${cy} A ${r} ${r} 0 0 1 ${cx + r} ${cy}`;
  return `<svg class="chart gauge" viewBox="0 0 ${size} ${size / 2 + 26}" width="${size}" role="img" aria-label="${esc(label)} ${v} of 100">
<path class="gauge-track" d="${d}" fill="none" stroke-width="16" stroke-linecap="round"/>
<path class="gauge-val ${cls}" d="${d}" fill="none" stroke-width="16" stroke-linecap="round" stroke-dasharray="${len.toFixed(2)} ${c.toFixed(2)}"/>
<text class="gauge-num" x="${cx}" y="${cy - 6}" text-anchor="middle">${v}</text>
<text class="gauge-lbl" x="${cx}" y="${cy + 18}" text-anchor="middle">${esc(label)}</text></svg>`;
}

/** Horizontal bars. items: [{label, value, max?, cls, note?}] */
function hbars(items, { width = 420, row = 26, labelW = 150, max = null, suffix = '' } = {}) {
  const m = max || Math.max(1, ...items.map((i) => i.max || i.value));
  const barW = width - labelW - 50;
  const h = items.length * row + 4;
  const rows = items.map((it, k) => {
    const y = k * row + 4;
    const w = Math.max(0, ((it.value / (it.max || m)) * barW));
    return `<text class="bar-lbl" x="0" y="${y + row / 2 + 4}">${esc(it.label)}</text>
<rect class="bar-track" x="${labelW}" y="${y + 4}" width="${barW}" height="${row - 10}" rx="4"/>
<rect class="bar ${esc(it.cls || '')}" x="${labelW}" y="${y + 4}" width="${w.toFixed(1)}" height="${row - 10}" rx="4"><title>${esc(it.label)}: ${it.value}${suffix}</title></rect>
<text class="bar-val" x="${labelW + barW + 6}" y="${y + row / 2 + 4}">${esc(it.note != null ? it.note : `${it.value}${suffix}`)}</text>`;
  }).join('');
  return `<svg class="chart hbars" viewBox="0 0 ${width} ${h}" width="100%" preserveAspectRatio="xMinYMin meet" role="img">${rows}</svg>`;
}

/** Grouped before/after vertical bars. groups: [{label, a, b}] */
function beforeAfter(groups, { width = 360, height = 170, aLabel = 'Before', bLabel = 'After' } = {}) {
  const max = Math.max(1, ...groups.flatMap((g) => [g.a, g.b]));
  const gw = (width - 20) / groups.length;
  const bw = Math.min(26, gw / 3);
  const base = height - 28;
  const bars = groups.map((g, i) => {
    const x = 20 + i * gw + gw / 2 - bw - 2;
    const ha = (g.a / max) * (base - 14);
    const hb = (g.b / max) * (base - 14);
    return `<rect class="bar ba-a ${esc(g.cls || '')}" x="${x}" y="${base - ha}" width="${bw}" height="${ha}" rx="3"><title>${esc(g.label)} ${aLabel}: ${g.a}</title></rect>
<rect class="bar ba-b ${esc(g.cls || '')}" x="${x + bw + 4}" y="${base - hb}" width="${bw}" height="${hb}" rx="3"><title>${esc(g.label)} ${bLabel}: ${g.b}</title></rect>
<text class="bar-val" x="${x + bw / 2}" y="${base - ha - 4}" text-anchor="middle">${g.a}</text>
<text class="bar-val" x="${x + bw * 1.5 + 4}" y="${base - hb - 4}" text-anchor="middle">${g.b}</text>
<text class="bar-lbl" x="${x + bw + 2}" y="${height - 8}" text-anchor="middle">${esc(g.label)}</text>`;
  }).join('');
  return `<svg class="chart ba" viewBox="0 0 ${width} ${height}" width="100%" role="img"><line class="axis" x1="10" y1="${base}" x2="${width}" y2="${base}"/>${bars}</svg>`;
}

/** Progress bar as SVG (no inline style needed). */
function progress(pct, { cls = '', width = 200, height = 10 } = {}) {
  const v = Math.max(0, Math.min(100, Number(pct) || 0));
  return `<svg class="chart progress" viewBox="0 0 ${width} ${height}" width="100%" height="${height}" preserveAspectRatio="none" role="img" aria-label="${v}%"><rect class="bar-track" width="${width}" height="${height}" rx="${height / 2}"/><rect class="bar ${esc(cls)}" width="${(v / 100) * width}" height="${height}" rx="${height / 2}"/></svg>`;
}

/**
 * Red vs blue "butterfly" chart, one row per risk. Left (red): how easy the attack is
 * (0..9). Right (blue): inherent score (faded) and residual score after controls (solid), 0..25.
 * rows: [{id, ease, score, rscore, href?}]
 */
function butterfly(rows, { width = 620, row = 24 } = {}) {
  const mid = width / 2;
  const lab = 26;
  const span = mid - lab - 34;
  const top = 26;
  const h = top + rows.length * row + 8;
  const body = rows.map((r, k) => {
    const y = top + k * row;
    const lw = (Math.max(0, r.ease) / 9) * span;
    const iw = (r.score / 25) * span;
    const rw = (r.rscore / 25) * span;
    const label = `<text class="t-strong" x="${mid}" y="${y + row / 2 + 4}" text-anchor="middle">${esc(r.id)}</text>`;
    return `${r.href ? `<a href="${esc(r.href)}">` : ''}${label}${r.href ? '</a>' : ''}
<rect class="c-red" x="${(mid - lab - lw).toFixed(1)}" y="${y + 4}" width="${lw.toFixed(1)}" height="${row - 8}" rx="3"><title>${esc(r.id)} ease of attack ${r.ease}/9</title></rect>
<text class="t-muted" x="${(mid - lab - lw - 4).toFixed(1)}" y="${y + row / 2 + 4}" text-anchor="end">${r.ease}</text>
<rect class="c-blue ba-b" x="${mid + lab}" y="${y + 4}" width="${iw.toFixed(1)}" height="${row - 8}" rx="3"><title>${esc(r.id)} inherent ${r.score}</title></rect>
<rect class="c-blue" x="${mid + lab}" y="${y + 7}" width="${rw.toFixed(1)}" height="${row - 14}" rx="2"><title>${esc(r.id)} residual ${r.rscore}</title></rect>
<text class="t-muted" x="${(mid + lab + iw + 4).toFixed(1)}" y="${y + row / 2 + 4}">${r.score} → ${r.rscore}</text>`;
  }).join('');
  return `<svg class="chart butterfly" viewBox="0 0 ${width} ${h}" width="100%" role="img" aria-label="Red team ease of attack versus blue team risk score per risk">
<text class="t-strong t-red" x="${mid - lab}" y="14" text-anchor="end">Red team: ease of attack</text>
<text class="t-strong t-blue" x="${mid + lab}" y="14">Blue team: risk score → after controls</text>
<line class="axis" x1="${mid - lab}" y1="${top - 4}" x2="${mid - lab}" y2="${h - 6}"/><line class="axis" x1="${mid + lab}" y1="${top - 4}" x2="${mid + lab}" y2="${h - 6}"/>
${body}</svg>`;
}

module.exports = { esc, donut, gauge, hbars, beforeAfter, progress, butterfly };
