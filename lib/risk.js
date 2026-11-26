'use strict';
/*
 * risk.js — risk scoring and the "what-if" control simulator (report §2, §6).
 * Inherent risk = likelihood x impact (1–5 each). Each roadmap control lowers the
 * likelihood and/or impact of the risks it treats; residual L and I never go
 * below 1. Applying every control reproduces the report's residual table (§6.2).
 */
const { band } = require('./data');

function scoreOf(l, i) { const s = l * i; return { score: s, band: band(s) }; }

/**
 * @param {Array<{id,l,i}>} risks current register (inherent)
 * @param {Array<{id,effects}>} controls catalogue
 * @param {string[]} selected control ids switched on
 */
function simulate(risks, controls, selected) {
  const on = new Set(selected);
  const rows = risks.map((r) => {
    let dl = 0;
    let di = 0;
    const by = [];
    for (const c of controls) {
      const e = c.effects[r.id];
      if (e && on.has(c.id)) { dl += e[0]; di += e[1]; by.push(c.id); }
    }
    const rl = Math.max(1, r.l - dl);
    const ri = Math.max(1, r.i - di);
    return { id: r.id, scenario: r.scenario, l: r.l, i: r.i, ...scoreOf(r.l, r.i),
      rl, ri, rscore: rl * ri, rband: band(rl * ri), controls: by };
  });
  const before = rows.reduce((a, r) => a + r.score, 0);
  const after = rows.reduce((a, r) => a + r.rscore, 0);
  const count = (key) => {
    const c = { Critical: 0, High: 0, Medium: 0, Low: 0 };
    for (const r of rows) c[r[key]] += 1;
    return c;
  };
  const effort = controls.filter((c) => on.has(c.id)).reduce((a, c) => a + c.effort, 0);
  return {
    rows, before, after, reduction: before - after,
    reductionPct: before ? Math.round(((before - after) / before) * 100) : 0,
    bandsBefore: count('band'), bandsAfter: count('rband'), effort,
    selected: [...on],
  };
}

/** Stand-alone value of each control: score points removed on its own, and per effort point. */
function controlValue(risks, controls) {
  const base = simulate(risks, controls, []).after;
  return controls.map((c) => {
    const alone = simulate(risks, controls, [c.id]).after;
    const reduction = base - alone;
    return { id: c.id, name: c.name, phase: c.phase, effort: c.effort, reduction,
      roi: Number((reduction / c.effort).toFixed(1)), treats: Object.keys(c.effects) };
  }).sort((a, b) => b.roi - a.roi);
}

function presets(controls) {
  const upTo = (p) => controls.filter((c) => c.phase <= p).map((c) => c.id);
  return {
    none: { label: 'No controls (today)', ids: [] },
    p0: { label: 'Phase 0 (0–30 days)', ids: upTo(0) },
    p1: { label: 'Phases 0–1 (3 months)', ids: upTo(1) },
    all: { label: 'Full plan (report §6.2)', ids: upTo(9) },
  };
}

module.exports = { simulate, controlValue, presets, scoreOf };
