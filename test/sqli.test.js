'use strict';
// Red team vs blue team: SQL-injection test range over HTTP.
const { test, before, after } = require('node:test');
const assert = require('node:assert');
const { setup } = require('./helpers');
const sqli = require('../lib/sqli');

const ctx = setup('sqli');
let admin;
before(async () => { await ctx.start(); admin = await ctx.client().login('admin'); });
after(() => ctx.stop());
const q = (sql, ...a) => ctx.db.get().prepare(sql).all(...a);

const ATT = (endpoint, input, extra = {}) => admin.json('/staff/api/store/request', { endpoint, input, as: 'attacker', ...extra });

test('SQLi lab: vulnerable build leaks customers via UNION, and the SOC sees source IP + payload', async () => {
  await admin.post('/staff/lab/sqli/defence', { action: 'reset' });
  const r = await ATT('search', "' UNION SELECT id, name, email, mobile FROM customers --");
  assert.strictEqual(r.status, 200);
  assert.strictEqual(r.body.result.leaked, true);
  assert.match(r.body.result.sql, /UNION SELECT id, name, email, mobile FROM customers/);
  assert.ok(r.body.result.rows.some((x) => /asha\.menon@gmail\.com/.test(JSON.stringify(x))));
  const a = q("SELECT * FROM alerts WHERE scenario = 'sqli-lab' ORDER BY id DESC LIMIT 1")[0];
  assert.strictEqual(a.src_ip, '192.0.2.45');
  assert.match(a.detail, /UNION/);
  assert.strictEqual(a.mitre_id, 'T1190');
});

test('SQLi lab: auth bypass and error-based leak work on the vulnerable build', async () => {
  const b = await ATT('login', "admin' --", { password: 'not-the-password' });
  assert.strictEqual(b.body.result.bypass, true);
  assert.strictEqual(b.body.result.loggedIn.username, 'admin');
  const e = await ATT('track', "NBTXN-1001'");
  assert.ok(e.body.result.error);
  assert.strictEqual(e.body.result.leaked, true);
});

test('SQLi lab: WAF rule blocks the payload at the edge (and still alerts)', async () => {
  await admin.post('/staff/lab/sqli/defence', { action: 'waf-on' });
  const r = await ATT('search', "' OR '1'='1' --");
  assert.strictEqual(r.body.result.blockedBy, 'waf');
  assert.strictEqual(r.body.result.sql, null, 'query never ran');
  const ok = await admin.json('/staff/api/store/request', { endpoint: 'search', input: 'Mysuru', as: 'customer' });
  assert.strictEqual(ok.body.result.rows.length, 1, 'normal customers unaffected');
  await admin.post('/staff/lab/sqli/defence', { action: 'waf-off' });
});

test('SQLi lab: blocking the attacker IP drops requests at the firewall', async () => {
  await admin.post('/staff/lab/sqli/defence', { action: 'block' });
  assert.strictEqual(q("SELECT COUNT(*) c FROM fw_dynamic WHERE ip = '192.0.2.45'")[0].c, 1);
  const r = await ATT('search', "' OR '1'='1' --");
  assert.strictEqual(r.body.result.blockedBy, 'firewall');
  await admin.post('/staff/lab/sqli/defence', { action: 'unblock' });
});

test('SQLi lab: patched build defeats EVERY payload (no WAF, no block)', async () => {
  await admin.post('/staff/lab/sqli/defence', { action: 'patched' });
  for (const p of sqli.PAYLOADS) {
    const r = await ATT(p.endpoint, p.value, { password: 'anything' });
    const res = r.body.result;
    assert.strictEqual(res.leaked, false, `patched leaked on ${p.id}`);
    assert.ok(!res.loggedIn, `patched bypass on ${p.id}`);
    assert.ok(res.sql === null || res.sql.includes('?'), `patched uses placeholders (${p.id})`);
  }
  const page = await admin.get('/staff/lab/sqli');
  assert.match(page.text, /id="build-name">patched</);
  assert.match(page.text, /data-def="build"/);
});

test('SQLi lab isolation: payloads never touch the console database', async () => {
  await admin.post('/staff/lab/sqli/defence', { action: 'vulnerable' });
  const usersBefore = q('SELECT COUNT(*) c FROM users')[0].c;
  const auditOk = ctx.db.verifyAudit().ok;
  await ATT('search', "'; DROP TABLE users; --");
  await ATT('search', "' UNION SELECT 1, name, sql, 0 FROM sqlite_master --");
  const schema = await ATT('search', "' UNION SELECT 1, name, sql, 0 FROM sqlite_master --");
  const names = schema.body.result.rows.map((r) => r.name);
  assert.ok(!names.includes('users') && !names.includes('audit') && !names.includes('alerts'));
  assert.strictEqual(q('SELECT COUNT(*) c FROM users')[0].c, usersBefore);
  assert.strictEqual(ctx.db.verifyAudit().ok, auditOk);
  assert.notStrictEqual(sqli.db(), ctx.db.get(), 'different database handles');
});

test('SQLi test range and pre-release pages are admin-only', async () => {
  const d = await ctx.client().login('dpo');
  assert.strictEqual((await d.get('/staff/lab/sqli')).status, 403);
  assert.strictEqual((await d.get('/staff/store?q=x')).status, 403);
  const anon = ctx.client();
  assert.strictEqual((await anon.get('/staff/store?q=x')).location, '/staff/login');
});

test('pre-release NetBanking pages (customer view) run through the same pipeline', async () => {
  const r = await admin.get("/staff/store?q=%27%20OR%20%271%27%3D%271%27%20--&as=attacker");
  assert.match(r.text, /DATA LEAKED/);
  const ok = await admin.get('/staff/store?code=NBTXN-1002&as=customer');
  assert.match(ok.text, /Settled/);
  await admin.post('/staff/lab/sqli/defence', { action: 'reset' });
});

// ---------------------------------------------------------------- LIVE DATABASE CONSOLE
test('live data panel reflects the REAL current sandbox rows (incl. sensitive columns)', async () => {
  await admin.post('/staff/lab/sqli/defence', { action: 'reset' });
  // rendered page shows the real rows read from the sandbox DB
  const page = await admin.get('/staff/lab/sqli');
  assert.match(page.text, /id="live-db"/);
  assert.match(page.text, /asha\.menon@gmail\.com/, 'real customer email on the page');
  assert.ok(page.text.includes(sqli.sha('Str0ng!UatAdmin#2026')), 'real admin password_hash on the page');
  assert.match(page.text, /\[INTERNAL\] Currency chest/, 'hidden internal branch row shown');
  // JSON snapshot endpoint returns the same real rows, live from the sandbox
  const d = JSON.parse((await admin.get('/staff/api/sqli/data')).text);
  assert.strictEqual(d.ok, true);
  const cust = d.snapshot.find((t) => t.name === 'customers');
  assert.strictEqual(cust.count, 5);
  assert.ok(cust.rows.some((x) => x.email === 'asha.menon@gmail.com' && x.mobile));
  const users = d.snapshot.find((t) => t.name === 'nb_users');
  assert.ok(users.rows.some((x) => x.username === 'admin' && /^[0-9a-f]{64}$/.test(x.password_hash)));
});

test('read-only query console runs a SELECT and returns real rows', async () => {
  const r = await admin.json('/staff/api/sqli/query', { sql: 'SELECT name, email, mobile FROM customers' });
  assert.strictEqual(r.body.result.ok, true);
  assert.strictEqual(r.body.result.rowCount, 5);
  assert.ok(r.body.result.rows.some((x) => x.email === 'asha.menon@gmail.com'));
  assert.deepStrictEqual(r.body.result.cols, ['name', 'email', 'mobile']);
});

test('read-only query console REFUSES writes, DDL, multi-statement and comments', async () => {
  const cases = [
    'DELETE FROM customers',
    'UPDATE customers SET email = \'x\'',
    'INSERT INTO customers (name) VALUES (\'x\')',
    'DROP TABLE customers',
    'SELECT 1; DROP TABLE customers',
    'SELECT * FROM customers; DELETE FROM customers',
    'PRAGMA table_info(customers)',
    "SELECT name FROM customers -- comment",
  ];
  for (const sql of cases) {
    const r = await admin.json('/staff/api/sqli/query', { sql });
    assert.strictEqual(r.body.result.ok, false, `should refuse: ${sql}`);
    assert.ok(r.body.result.error, `error message for: ${sql}`);
  }
  // the sandbox rows are untouched after every refused write attempt
  const d = JSON.parse((await admin.get('/staff/api/sqli/data')).text);
  assert.strictEqual(d.snapshot.find((t) => t.name === 'customers').count, 5);
});

test('read-only query console cannot reach the console database tables', async () => {
  const usersBefore = q('SELECT COUNT(*) c FROM users')[0].c;
  const auditOk = ctx.db.verifyAudit().ok;
  for (const tbl of ['users', 'audit', 'alerts', 'fw_dynamic', 'settings']) {
    const r = await admin.json('/staff/api/sqli/query', { sql: `SELECT * FROM ${tbl}` });
    assert.strictEqual(r.body.result.ok, false, `console table ${tbl} must be unreachable`);
    assert.match(r.body.result.error, /no such table/i);
  }
  assert.strictEqual(q('SELECT COUNT(*) c FROM users')[0].c, usersBefore, 'console users unchanged');
  assert.strictEqual(ctx.db.verifyAudit().ok, auditOk, 'audit chain intact');
});

test('read-only query console is controller-only', async () => {
  const d = await ctx.client().login('dpo');
  const r = await d.json('/staff/api/sqli/query', { sql: 'SELECT 1' });
  assert.strictEqual(r.status, 403);
  assert.strictEqual((await d.get('/staff/api/sqli/data')).status, 403);
});

test('blocking the attacker IP gives a REAL 403 on POST /staff/store/live', async () => {
  await admin.post('/staff/lab/sqli/defence', { action: 'reset' });
  const before = await admin.json('/staff/store/live', { endpoint: 'search', input: "' UNION SELECT id, name, email, mobile FROM customers --", as: 'attacker' });
  assert.strictEqual(before.status, 200);
  assert.strictEqual(before.body.leaked, true);
  await admin.post('/staff/lab/sqli/defence', { action: 'block' });
  const blocked = await admin.json('/staff/store/live', { endpoint: 'search', input: "' UNION SELECT id, name, email, mobile FROM customers --", as: 'attacker' });
  assert.strictEqual(blocked.status, 403, 'real HTTP 403 from the firewall');
  assert.strictEqual(blocked.body.blockedBy, 'firewall');
  await admin.post('/staff/lab/sqli/defence', { action: 'unblock' });
});

test('patched build leaks 0 rows while the live rows stay intact', async () => {
  await admin.post('/staff/lab/sqli/defence', { action: 'patched' });
  const r = await ATT('search', "' UNION SELECT id, name, email, mobile FROM customers --");
  assert.strictEqual(r.body.result.leaked, false);
  assert.ok(!r.body.result.rows.some((x) => /@/.test(JSON.stringify(x))), 'no customer emails leaked');
  // the real customer rows are still all present (sandbox never destroyed)
  const d = JSON.parse((await admin.get('/staff/api/sqli/data')).text);
  assert.strictEqual(d.snapshot.find((t) => t.name === 'customers').count, 5);
  // and the read-only console still proves the rows are there
  const sel = await admin.json('/staff/api/sqli/query', { sql: 'SELECT COUNT(*) AS n FROM customers' });
  assert.strictEqual(sel.body.result.rows[0].n, 5);
  await admin.post('/staff/lab/sqli/defence', { action: 'reset' });
});
