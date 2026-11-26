'use strict';
// Live backend reality: real-request lockout, block-IP middleware 403, the patched
// build over real HTTP, sandbox isolation, and the SSE live-activity feed.
const { test, before, after } = require('node:test');
const assert = require('node:assert');
const http = require('node:http');
const { setup } = require('./helpers');
const sqli = require('../lib/sqli');
const activity = require('../lib/activity');

const ctx = setup('live');
let admin;
before(async () => { await ctx.start(); admin = await ctx.client().login('admin'); });
after(() => ctx.stop());
const q = (sql, ...a) => ctx.db.get().prepare(sql).all(...a);

test('account lockout is enforced via real /login requests, and refuses the correct password while locked', async () => {
  ctx.app.locals.loginLimiter.reset();
  ctx.db.get().prepare("UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE username = 'viewer'").run();
  const client = ctx.client();
  await client.get('/staff/login'); // session + CSRF
  let last;
  for (let i = 0; i < 5; i++) last = await client.post('/staff/login', { username: 'viewer', password: `wrong-${i}` });
  assert.strictEqual(last.status, 423, 'the 5th failure locks the account');
  const row = q("SELECT failed_attempts, locked_until FROM users WHERE username = 'viewer'")[0];
  assert.strictEqual(row.failed_attempts, 5);
  assert.ok(row.locked_until && Date.parse(row.locked_until) > Date.now(), 'locked_until is set in the DB');
  const good = await client.post('/staff/login', { username: 'viewer', password: 'ChangeMe!View1' });
  assert.strictEqual(good.status, 423, 'correct password is refused while locked');
});

test('Block IP installs a deny rule that middleware enforces with 403 on the next live request', async () => {
  await admin.post('/staff/lab/sqli/defence', { action: 'reset' });
  const first = await admin.json('/staff/store/live', { endpoint: 'search', input: "' OR '1'='1' --", as: 'attacker' });
  assert.strictEqual(first.status, 200);
  assert.strictEqual(first.body.leaked, true, 'leaks before any block');

  await admin.post('/staff/lab/sqli/defence', { action: 'block' });
  assert.strictEqual(q("SELECT COUNT(*) c FROM fw_dynamic WHERE ip = '192.0.2.45'")[0].c, 1, 'deny rule row exists');

  const blocked = await admin.json('/staff/store/live', { endpoint: 'search', input: "' OR '1'='1' --", as: 'attacker' });
  assert.strictEqual(blocked.status, 403, 'next request is a real HTTP 403');
  assert.strictEqual(blocked.body.blockedBy, 'firewall');

  // a different (customer) source is unaffected
  const ok = await admin.json('/staff/store/live', { endpoint: 'search', input: 'Mysuru', as: 'customer' });
  assert.strictEqual(ok.status, 200);
  await admin.post('/staff/lab/sqli/defence', { action: 'unblock' });
});

test('WAF on returns a real 403 for an injection payload over the live pipeline', async () => {
  await admin.post('/staff/lab/sqli/defence', { action: 'reset' });
  await admin.post('/staff/lab/sqli/defence', { action: 'waf-on' });
  const r = await admin.json('/staff/store/live', { endpoint: 'search', input: "' UNION SELECT id, name, email, mobile FROM customers --", as: 'attacker' });
  assert.strictEqual(r.status, 403);
  assert.strictEqual(r.body.blockedBy, 'waf');
  await admin.post('/staff/lab/sqli/defence', { action: 'reset' });
});

test('patched build defeats EVERY payload over real HTTP, and the sandbox stays isolated from the console DB', async () => {
  await admin.post('/staff/lab/sqli/defence', { action: 'reset' });
  const usersBefore = q('SELECT COUNT(*) c FROM users')[0].c;
  const auditOk = ctx.db.verifyAudit().ok;
  await admin.post('/staff/lab/sqli/defence', { action: 'patched' });
  for (const p of sqli.PAYLOADS) {
    const r = await admin.json('/staff/store/live', { endpoint: p.endpoint, input: p.value, as: 'attacker', password: 'anything' });
    assert.strictEqual(r.status, 200, `patched request ${p.id} is not blocked`);
    assert.strictEqual(r.body.leaked, false, `patched leaked on ${p.id}`);
    assert.ok(!r.body.loggedIn, `patched auth bypass on ${p.id}`);
    assert.ok(r.body.sql === null || r.body.sql.includes('?'), `patched uses placeholders (${p.id})`);
  }
  // the vulnerable DROP/UNION payloads never touched the console tables
  assert.strictEqual(q('SELECT COUNT(*) c FROM users')[0].c, usersBefore);
  assert.strictEqual(ctx.db.verifyAudit().ok, auditOk);
  assert.notStrictEqual(sqli.db(), ctx.db.get(), 'different database handles');
  await admin.post('/staff/lab/sqli/defence', { action: 'reset' });
});

test('the live pipeline is admin-only', async () => {
  const dpo = await ctx.client().login('dpo');
  const r = await dpo.json('/staff/store/live', { endpoint: 'search', input: 'Mysuru', as: 'customer' });
  assert.strictEqual(r.status, 403);
});

test('lib/activity records an http line and a db line with a redacted (values-free) change', () => {
  activity.http({ method: 'GET', path: '/unit-probe', status: 200, ip: '127.0.0.1', verdict: 'pass' });
  activity.dbWrite({ op: 'UPDATE', table: 'users', sql: 'UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?', info: { changes: 1 } });
  const r = activity.recent(10);
  assert.ok(r.some((e) => e.type === 'http' && e.path === '/unit-probe' && e.status === 200));
  const dbLine = [...r].reverse().find((e) => e.type === 'db');
  assert.match(dbLine.change, /failed_attempts/);
  assert.match(dbLine.change, /locked_until/);
  assert.ok(!/\?/.test(dbLine.change) && !/2026/.test(dbLine.change), 'no bound values are leaked into the feed');
});

test('the Live activity SSE stream emits an event when a request is handled', async () => {
  const buf = await new Promise((resolve, reject) => {
    let data = '';
    const req = http.get(ctx.base + '/staff/activity/stream', (res) => {
      res.on('data', (c) => { data += c; if (/event: activity/.test(data)) { res.destroy(); resolve(data); } });
      res.on('error', reject);
    });
    req.on('error', reject);
    // once connected, generate a request that produces an http activity entry
    setTimeout(() => { fetch(ctx.base + '/staff/firewall').catch(() => {}); }, 150);
    setTimeout(() => { try { req.destroy(); } catch { /* ignore */ } reject(new Error('no SSE activity event within timeout')); }, 5000);
  });
  assert.match(buf, /event: hello/);
  assert.match(buf, /event: activity/);
});
