'use strict';
/*
 * SQL-injection test range (Ch19/15, R5): a pre-release NetBanking build
 * (branch locator, transaction lookup, login) with an admin-only switch between
 * the vulnerable build and the patched build. Vulnerable queries run ONLY against
 * the isolated in-memory test-range database in lib/sqli.js — never the portal or
 * net banking tables. POST /staff/store/live passes through firewall-deny, IDS and
 * WAF as real Express middleware so a blocked source gets a genuine HTTP 403.
 */
const ids = require('../lib/ids');
const soc = require('../lib/soc');
const sqli = require('../lib/sqli');

const ATTACKER_IP = '192.0.2.45';
const CUSTOMER_IP = '192.0.2.10';

module.exports = function sqliRoutes(app, ctx) {
  const { db, sec } = ctx;
  const q = (sql) => db.get().prepare(sql);

  function alert(fields) {
    const info = q(`INSERT INTO alerts (at, scenario, sid, rule, type, severity, mitre_id, mitre_name, tactic, src_ip, dst_ip, target, detail, response, block_ip, status)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(db.now(), fields.scenario, fields.sid, fields.rule, fields.type || 'signature', fields.severity,
      fields.mitre_id, fields.mitre_name, fields.tactic, fields.src_ip || null, fields.dst_ip || null, fields.target || null, fields.detail,
      fields.response || null, fields.block_ip || null, fields.status || 'open');
    const row = q('SELECT * FROM alerts WHERE id = ?').get(Number(info.lastInsertRowid));
    soc.bus.emit('alert', row);
    return row;
  }

  // ==================================================================== SQL INJECTION LAB
  const build = () => db.setting('sqli.build', 'vulnerable');
  const waf = () => db.setting('sqli.waf', 'off') === 'on';

  /** Run the query against the sandbox (vulnerable or patched) and decide whether it leaked. */
  function runStore(endpoint, input, password) {
    const impl = build() === 'patched' ? sqli.patched : sqli.vulnerable;
    const r = endpoint === 'login' ? impl.login(input, password || '') : impl[endpoint](input);
    const res = { sql: r.sql, params: r.params || null, rows: r.rows, error: r.error || null, loggedIn: r.loggedIn || null, bypass: false, leaked: false };
    const text = JSON.stringify(r.rows);
    if (endpoint === 'search') res.leaked = /@|CREATE TABLE|\[UNRELEASED\]|\[INTERNAL\]/.test(text);
    if (endpoint === 'track') res.leaked = r.rows.length > 1 || /[0-9a-f]{64}/.test(text);
    if (endpoint === 'login' && r.loggedIn) {
      const real = sqli.db().prepare('SELECT password_hash FROM nb_users WHERE id = ?').get(r.loggedIn.id);
      res.bypass = !real || real.password_hash !== sqli.sha(password || '');
      res.leaked = res.bypass;
    }
    if (build() === 'vulnerable' && r.error) res.leaked = true; // raw DB error disclosed
    return res;
  }

  /** What the feature was SUPPOSED to return for this input: the patched (correct) build's
   *  answer. Paired with the actual (possibly injected) result it gives a clean before -> after. */
  function intendedFor(endpoint, input, password) {
    const r = endpoint === 'login' ? sqli.patched.login(input, password || '') : sqli.patched[endpoint](input);
    const rows = r.rows || [];
    return { endpoint, rows, count: rows.length, rejected: !!r.rejected, loggedIn: r.loggedIn || null, error: r.error || null };
  }

  /** One storefront request through firewall -> WAF/IDS -> app (vulnerable or patched). */
  function storeRequest(endpoint, input, password, srcIp, actor) {
    const layers = [];
    const out = { endpoint, input, srcIp, build: build(), waf: waf(), layers, sql: null, params: null, rows: [], error: null, leaked: false, blockedBy: null, alert: null };
    const block = q("SELECT * FROM fw_dynamic WHERE ip = ? ORDER BY id LIMIT 1").get(srcIp);
    if (block) {
      layers.push({ layer: 'Firewall', state: 'blocked', why: `Dynamic rule for ${srcIp} (${block.reason}) — request dropped before reaching the app.` });
      out.blockedBy = 'firewall';
      db.audit(actor, 'lab.sqli_dropped', `${endpoint} from ${srcIp} dropped by firewall`);
      return out;
    }
    layers.push({ layer: 'Firewall', state: 'pass', why: `No block for ${srcIp}; TCP 443 allowed by rule 1.` });
    const attack = ids.SQLI_RE.test(input) || /'/.test(input);
    if (attack) {
      out.alert = alert({ scenario: 'sqli-lab', sid: 1000005, rule: 'SQL injection in HTTP request', severity: 'high', mitre_id: 'T1190',
        mitre_name: 'Exploit Public-Facing Application', tactic: 'Initial Access', src_ip: srcIp, dst_ip: '198.51.100.20', target: `uat:${endpoint}`,
        detail: `${waf() ? 'WAF BLOCKED' : 'reached app'} (${build()} build): ${endpoint} ${JSON.stringify(input).slice(0, 100)}`, response: 'block_ip', block_ip: srcIp,
        status: waf() ? 'contained' : 'open' });
      layers.push({ layer: 'IDS (NIDS)', state: 'alert', why: `SID 1000005 matched; alert #${out.alert.id} streamed to the SOC with source ${srcIp}.` });
    } else {
      layers.push({ layer: 'IDS (NIDS)', state: 'pass', why: 'No signature matched.' });
    }
    if (waf() && attack) {
      layers.push({ layer: 'WAF', state: 'blocked', why: 'AWS WAF SQLi managed rule (SQLi_QUERYARGUMENTS) matched; the request never reaches the app. (On the live route POST /staff/store/live this is a real HTTP 403.)' });
      out.blockedBy = 'waf';
      return out;
    }
    layers.push({ layer: 'WAF', state: waf() ? 'pass' : 'off', why: waf() ? 'Inspected: no SQLi pattern.' : 'SQLi rule not enabled.' });
    const r = runStore(endpoint, input, password);
    Object.assign(out, { sql: r.sql, params: r.params, rows: r.rows, error: r.error, loggedIn: r.loggedIn, bypass: r.bypass, leaked: r.leaked });
    out.intended = intendedFor(endpoint, input, password);
    layers.push({ layer: `App (${build()} build)`, state: out.leaked ? 'breached' : 'safe',
      why: build() === 'patched'
        ? 'Parameterised query: the payload is bound as data and can never change the SQL; input validated; generic errors.'
        : (out.leaked ? 'Input was concatenated into the SQL string and changed the query logic.' : 'Query ran (no leak for this input).') });
    db.audit(actor, 'lab.sqli_request', `${endpoint} from ${srcIp} [${build()}${waf() ? '+WAF' : ''}] -> ${out.leaked ? 'LEAKED' : 'no leak'}`);
    return out;
  }

  const ENDPOINTS = ['search', 'track', 'login'];
  const readReq = (b) => ({
    endpoint: sec.v.oneOf(b.endpoint, 'Endpoint', ENDPOINTS),
    input: sec.v.str(b.input, 'Input', { max: 200, required: false }),
    password: sec.v.str(b.password, 'Password', { max: 100, required: false }),
    srcIp: sec.v.oneOf(b.as || 'attacker', 'Source', ['attacker', 'customer']) === 'attacker' ? ATTACKER_IP : CUSTOMER_IP,
  });

  function renderLab(req, res, result) {
    res.render('lab_sqli', { title: 'SQL injection (red vs blue)', payloads: sqli.PAYLOADS, build: build(), waf: waf(), result,
      blocked: q("SELECT * FROM fw_dynamic WHERE ip = ?").get(ATTACKER_IP), attackerIp: ATTACKER_IP, customerIp: CUSTOMER_IP,
      alerts: q("SELECT * FROM alerts WHERE scenario = 'sqli-lab' ORDER BY id DESC LIMIT 12").all(), tables: sqli.tables(),
      snapshot: sqli.snapshot() });
  }

  // Live data panel: the ACTUAL current contents of the sandbox tables, read at request time.
  app.get('/api/sqli/data', ctx.requirePerm('lab.sqli'), (req, res) => res.json({ ok: true, snapshot: sqli.snapshot() }));

  // Read-only teaching console: run ONE SELECT against the isolated sandbox. SELECT-only,
  // single statement, sandbox connection only, row/time capped — it can never touch the
  // console's real tables and can never write. Controller-only (same perm as the lab).
  app.post('/api/sqli/query', ctx.requirePerm('lab.sqli'), ctx.handle((req, res) => {
    const sql = sec.v.text(req.body.sql, 'Query', { max: 500, required: false });
    const r = sqli.safeSelect(sql);
    db.audit(ctx.actor(req), 'lab.sqli_query', `read-only console: ${r.ok ? 'ok' : 'rejected'} ${JSON.stringify(String(sql)).slice(0, 120)}`);
    res.json({ ok: true, result: r });
  }));

  app.get('/lab/sqli', ctx.requirePerm('lab.sqli'), (req, res) => renderLab(req, res, null));
  app.post('/lab/sqli/attack', ctx.requirePerm('lab.sqli'), ctx.handle((req, res) => {
    const r = readReq(req.body);
    req.simSourceIp = r.srcIp;
    renderLab(req, res, storeRequest(r.endpoint, r.input, r.password, r.srcIp, ctx.actor(req)));
  }, '/staff/lab/sqli'));
  app.post('/api/store/request', ctx.requirePerm('lab.sqli'), ctx.handle((req, res) => {
    const r = readReq(req.body);
    req.simSourceIp = r.srcIp;
    const result = storeRequest(r.endpoint, r.input, r.password, r.srcIp, ctx.actor(req));
    req.activityVerdict = result.blockedBy ? `${result.blockedBy}-block` : result.leaked ? 'leak' : 'pass';
    res.json({ ok: true, result });
  }));

  // --- Real request pipeline for the live demo (genuine HTTP status codes) ------
  // POST /staff/store/live passes through firewall-deny, IDS and WAF as actual Express
  // middleware, so a blocked source gets a real 403 (not a 200 with a flag) and
  // the next request after "Block IP" is dropped by middleware. `npm run demo:sqli`
  // drives this from a second terminal; it is visible on the Live activity feed.
  function storefrontGuard(req, res, next) {
    const as = sec.v.oneOf((req.body && req.body.as) || 'attacker', 'Source', ['attacker', 'customer']);
    const srcIp = as === 'attacker' ? ATTACKER_IP : CUSTOMER_IP;
    const endpoint = sec.v.oneOf((req.body && req.body.endpoint) || 'search', 'Endpoint', ENDPOINTS);
    const input = sec.v.str(req.body && req.body.input, 'Input', { max: 200, required: false });
    const password = sec.v.str(req.body && req.body.password, 'Password', { max: 100, required: false });
    const actor = ctx.actor(req);
    req.simSourceIp = srcIp;
    const block = q('SELECT * FROM fw_dynamic WHERE ip = ? ORDER BY id LIMIT 1').get(srcIp);
    if (block) {
      req.activityVerdict = 'fw-deny';
      db.audit(actor, 'lab.sqli_dropped', `${endpoint} from ${srcIp} dropped by firewall (${block.reason})`);
      return res.status(403).json({ ok: false, status: 403, blockedBy: 'firewall', srcIp, endpoint, why: `Firewall deny rule for ${srcIp}: request dropped before it reaches the app.` });
    }
    const attack = ids.SQLI_RE.test(input) || /'/.test(input);
    let a = null;
    if (attack) {
      a = alert({ scenario: 'sqli-lab', sid: 1000005, rule: 'SQL injection in HTTP request', severity: 'high', mitre_id: 'T1190',
        mitre_name: 'Exploit Public-Facing Application', tactic: 'Initial Access', src_ip: srcIp, dst_ip: '198.51.100.20', target: `uat:${endpoint}`,
        detail: `${waf() ? 'WAF BLOCKED' : 'reached app'} (${build()} build): ${endpoint} ${JSON.stringify(input).slice(0, 100)}`,
        response: 'block_ip', block_ip: srcIp, status: waf() ? 'contained' : 'open' });
      req.activityVerdict = 'ids-alert';
    }
    if (waf() && attack) {
      req.activityVerdict = 'waf-block';
      return res.status(403).json({ ok: false, status: 403, blockedBy: 'waf', srcIp, endpoint, alertId: a && a.id, why: 'AWS WAF SQLi managed rule (SQLi_QUERYARGUMENTS) returned HTTP 403.' });
    }
    req.sqliLive = { endpoint, input, password, srcIp, alertId: a ? a.id : null };
    return next();
  }

  app.post('/store/live', ctx.requirePerm('lab.sqli'), ctx.handle(storefrontGuard), ctx.handle((req, res) => {
    const { endpoint, input, password, srcIp, alertId } = req.sqliLive;
    const r = runStore(endpoint, input, password);
    req.activityVerdict = req.activityVerdict || (r.leaked ? 'leak' : 'pass');
    db.audit(ctx.actor(req), 'lab.sqli_request', `${endpoint} from ${srcIp} [${build()}${waf() ? '+WAF' : ''}] -> ${r.leaked ? 'LEAKED' : 'no leak'}`);
    res.json({ ok: true, status: 200, blockedBy: null, endpoint, input, srcIp, build: build(), waf: waf(),
      sql: r.sql, params: r.params, rows: r.rows, error: r.error, leaked: r.leaked, loggedIn: r.loggedIn, bypass: r.bypass, alertId,
      intended: intendedFor(endpoint, input, password) });
  }));

  app.post('/lab/sqli/defence', ctx.requirePerm('lab.sqli'), ctx.handle((req, res) => {
    const action = sec.v.oneOf(req.body.action, 'Action', ['patched', 'vulnerable', 'waf-on', 'waf-off', 'block', 'unblock', 'reset']);
    const actor = ctx.actor(req);
    let msg;
    if (action === 'patched' || action === 'vulnerable') {
      db.setSetting('sqli.build', action);
      msg = action === 'patched' ? 'Patched build deployed: parameterised queries + input validation.' : 'Pre-release (vulnerable) build redeployed to the test range.';
    } else if (action === 'waf-on' || action === 'waf-off') {
      db.setSetting('sqli.waf', action === 'waf-on' ? 'on' : 'off');
      msg = action === 'waf-on' ? 'WAF SQLi managed rule enabled at the edge.' : 'WAF SQLi rule disabled.';
    } else if (action === 'block') {
      soc.blockIp(db, ATTACKER_IP, { actor, reason: 'SQLi test range: attacker source blocked' });
      q("UPDATE alerts SET status = 'contained', acted_by = ?, acted_at = ?, action_taken = ? WHERE scenario = 'sqli-lab' AND status = 'open'")
        .run(actor, db.now(), `Blocked ${ATTACKER_IP}`);
      msg = `Firewall rule added: ${ATTACKER_IP} blocked.`;
    } else if (action === 'unblock') {
      q("DELETE FROM fw_dynamic WHERE ip = ? AND kind = 'block_ip'").run(ATTACKER_IP);
      msg = `Block on ${ATTACKER_IP} removed.`;
    } else {
      db.setSetting('sqli.build', 'vulnerable');
      db.setSetting('sqli.waf', 'off');
      q("DELETE FROM fw_dynamic WHERE ip = ? AND kind = 'block_ip'").run(ATTACKER_IP);
      sqli.reset();
      msg = 'Test range reset: pre-release build, WAF off, no block, data re-seeded.';
    }
    ctx.audit(req, 'lab.sqli_defence', msg);
    if (sec.wantsJson(req)) return res.json({ ok: true, message: msg, build: build(), waf: waf() });
    ctx.flash(req, 'ok', msg);
    res.redirect('/staff/lab/sqli');
  }, '/staff/lab/sqli'));

  // ---- the pre-release NetBanking feature pages (test range), wired through the same pipeline
  app.get('/store', ctx.requirePerm('lab.sqli'), ctx.handle((req, res) => {
    let result = null;
    const as = req.query.as === 'customer' ? 'customer' : 'attacker';
    if (req.query.q != null) result = storeRequest('search', sec.v.str(req.query.q, 'Search', { max: 200, required: false }), '', as === 'attacker' ? ATTACKER_IP : CUSTOMER_IP, ctx.actor(req));
    else if (req.query.code != null) result = storeRequest('track', sec.v.str(req.query.code, 'Transaction reference', { max: 200, required: false }), '', as === 'attacker' ? ATTACKER_IP : CUSTOMER_IP, ctx.actor(req));
    res.render('store', { title: 'NetBanking pre-release build (UAT)', result, build: build(), waf: waf(), as, q: req.query.q || '', code: req.query.code || '' });
  }, '/staff/store'));
  app.post('/store/login', ctx.requirePerm('lab.sqli'), ctx.handle((req, res) => {
    const r = readReq({ ...req.body, endpoint: 'login', input: req.body.username });
    const result = storeRequest('login', r.input, r.password, r.srcIp, ctx.actor(req));
    res.render('store', { title: 'NetBanking pre-release build (UAT)', result, build: build(), waf: waf(), as: req.body.as === 'customer' ? 'customer' : 'attacker', q: '', code: '' });
  }, '/staff/store'));
};

module.exports.ATTACKER_IP = ATTACKER_IP;
