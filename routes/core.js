'use strict';
/*
 * Dashboard, organisation & assets and the editable risk register (blue team /
 * red team / compare).
 */
const data = require('../lib/data');
const iot = require('../lib/iot');
const rb = require('../lib/redblue');

const BANDS = ['Critical', 'High', 'Medium', 'Low'];

function loadRisks(db) {
  return db.get().prepare('SELECT * FROM risks ORDER BY id').all()
    .sort((a, b) => Number(a.id.slice(1)) - Number(b.id.slice(1)))
    .map((r) => ({ ...r, score: r.l * r.i, band: data.band(r.l * r.i), rscore: r.rl * r.ri, rband: data.band(r.rl * r.ri) }));
}

/** Composite control posture from what the trimmed console still owns: branch & ATM
 * device hygiene and MFA coverage for the privileged roles. */
function posture(db) {
  const devices = db.get().prepare('SELECT * FROM iot_devices').all();
  const iotAvg = devices.length ? Math.round(devices.reduce((a, d) => a + iot.assess(d).hygiene, 0) / devices.length) : 100;
  const mfaUsers = db.get().prepare("SELECT COUNT(*) c, SUM(mfa_enabled) e FROM users WHERE role IN ('security_admin','privacy_officer')").get();
  const mfaPct = mfaUsers.c ? Math.round(((mfaUsers.e || 0) / mfaUsers.c) * 100) : 0;
  const composite = Math.round((iotAvg + mfaPct) / 2);
  return { iotAvg, mfaPct, composite, devices };
}

module.exports = function coreRoutes(app, ctx) {
  const { db, sec } = ctx;

  // ============================================================ Dashboard
  app.get('/', (req, res) => {
    const risks = loadRisks(db);
    const p = posture(db);
    const bandCount = (key) => BANDS.map((b) => ({ b, n: risks.filter((r) => r[key] === b).length }));
    const sevRows = db.get().prepare("SELECT severity, COUNT(*) n FROM alerts WHERE at >= ? GROUP BY severity").all(new Date(Date.now() - 86400000).toISOString());
    const sev = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const r of sevRows) sev[r.severity] = r.n;
    const openAlerts = db.get().prepare("SELECT COUNT(*) c FROM alerts WHERE status = 'open'").get().c;
    const mtta = db.get().prepare("SELECT AVG((julianday(acted_at) - julianday(at)) * 1440) m FROM alerts WHERE acted_at IS NOT NULL").get().m;
    const exposure = risks.reduce((a, r) => a + r.score, 0);
    const residual = risks.reduce((a, r) => a + r.rscore, 0);
    res.render('overview', {
      title: 'Dashboard', risks, p, sev, openAlerts, mtta: mtta != null ? Math.round(mtta) : null,
      bandsBefore: bandCount('band'), bandsResidual: bandCount('rband'), exposure, residual,
      blocks: db.get().prepare('SELECT COUNT(*) c FROM fw_dynamic').get().c,
      recentAlerts: db.get().prepare('SELECT * FROM alerts ORDER BY id DESC LIMIT 6').all(),
      audit: db.recentAudit(8), nist: data.NIST_CSF, assets: data.ASSETS, vlans: data.VLANS.length, zones: data.ZONES.length,
      fwRules: data.FIREWALL_RULES.length,
    });
  });

  // ============================================================ Organisation & assets
  app.get('/org', (req, res) => {
    const types = [...new Set(data.ASSETS.map((a) => a.type))];
    const type = types.includes(req.query.type) ? req.query.type : '';
    const sel = data.ASSETS.find((a) => a.id === req.query.asset) || null;
    const risks = loadRisks(db);
    const assets = data.ASSETS.filter((a) => !type || a.type === type).map((a) => ({
      ...a, risks: risks.filter((r) => r.assets.split(/,\s*/).includes(a.id)).map((r) => r.id),
    }));
    const selRisks = sel ? risks.filter((r) => r.assets.split(/,\s*/).includes(sel.id)) : [];
    const selSystems = sel ? data.SYSTEMS.filter((s) => s.asset === sel.id) : [];
    const crit = ['Critical', 'High', 'Medium'].map((c) => ({ label: c, value: data.ASSETS.filter((a) => a.crit === c).length, cls: `band-${c.toLowerCase()}` }));
    res.render('org', { title: 'Organisation & assets', assets, types, type, sel, selRisks, selSystems,
      systems: data.SYSTEMS, users: data.USER_GROUPS, crit });
  });

  // ============================================================ Risk register + heat map (editable)
  app.get('/risks', (req, res) => {
    const all = loadRisks(db);
    const l = Number(req.query.l) || null;
    const i = Number(req.query.i) || null;
    const filter = l >= 1 && l <= 5 && i >= 1 && i <= 5 ? { l, i } : null;
    const view = req.query.view === 'residual' ? 'residual' : 'inherent';
    const risks = all.slice().sort((a, b) => b.score - a.score).filter((r) => !filter
      || (view === 'residual' ? r.rl === filter.l && r.ri === filter.i : r.l === filter.l && r.i === filter.i));
    const grid = {};
    for (const r of all) {
      const key = view === 'residual' ? `${r.rl}_${r.ri}` : `${r.l}_${r.i}`;
      (grid[key] = grid[key] || []).push(r.id);
    }
    const edit = all.find((r) => r.id === req.query.edit) || null;
    // red-team (attacker) and blue-team (defender) points of view on the same risks
    const pov = ['red', 'blue', 'compare'].includes(req.query.pov) ? req.query.pov : 'blue';
    const critRank = { Critical: 3, High: 2, Medium: 1 };
    const enrich = (r) => {
      const ids = r.assets.split(/,\s*/);
      const assets = data.ASSETS.filter((a) => ids.includes(a.id));
      const top = assets.reduce((m, a) => (critRank[a.crit] > critRank[m] ? a.crit : m), 'Medium');
      return { ...r, red: rb.RED[r.id], blue: rb.BLUE[r.id], ease: rb.easeOfEntry(r.id), assetValue: top, assetList: assets };
    };
    const povRisks = all.map(enrich);
    const easiest = povRisks.slice().sort((a, b) => b.ease - a.ease || b.score - a.score);
    const focus = povRisks.find((r) => r.id === req.query.id) || (pov === 'compare' ? easiest[0] : null);
    res.render('risks', { title: 'Risk register', risks, all, grid, filter, view, band: data.band, edit, pov, povRisks, easiest, focus,
      total: all.reduce((a, r) => a + r.score, 0), residual: all.reduce((a, r) => a + r.rscore, 0) });
  });

  app.post('/risks/:id', ctx.requirePerm('risk.edit'), ctx.handle((req, res) => {
    const r = db.get().prepare('SELECT * FROM risks WHERE id = ?').get(String(req.params.id));
    if (!r) throw new sec.ValidationError('Unknown risk.');
    const l = sec.v.int(req.body.l, 'Likelihood', { min: 1, max: 5 });
    const i = sec.v.int(req.body.i, 'Impact', { min: 1, max: 5 });
    const rl = sec.v.int(req.body.rl, 'Residual likelihood', { min: 1, max: 5 });
    const ri = sec.v.int(req.body.ri, 'Residual impact', { min: 1, max: 5 });
    const status = sec.v.oneOf(req.body.status, 'Status', ['Open', 'Treating', 'Accepted', 'Closed']);
    db.get().prepare('UPDATE risks SET l = ?, i = ?, rl = ?, ri = ?, status = ?, updated_at = ? WHERE id = ?').run(l, i, rl, ri, status, db.now(), r.id);
    const msg = `${r.id}: ${r.l}x${r.i}=${r.l * r.i} (${data.band(r.l * r.i)}) -> ${l}x${i}=${l * i} (${data.band(l * i)}); residual ${rl}x${ri}; ${status}`;
    ctx.audit(req, 'risk.rescore', msg);
    ctx.flash(req, 'ok', `Re-scored ${msg}`);
    res.redirect(`/staff/risks#${r.id}`);
  }, (req) => `/staff/risks?edit=${encodeURIComponent(req.params.id)}`));
};

module.exports.loadRisks = loadRisks;
module.exports.posture = posture;
