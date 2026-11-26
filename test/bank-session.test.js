'use strict';
// Customer session limits: idle timeout, absolute timeout, per-IP login rate limit.
const { test, before, after } = require('node:test');
const assert = require('node:assert');
const { setupBank, C } = require('./bank-helpers');

const ctx = setupBank('session', { NB_IDLE_MINUTES: '0.02', NB_ABSOLUTE_MINUTES: '0.06', NB_LOGIN_RATE: '6' }); // 1.2 s idle, 3.6 s max
before(async () => { await ctx.start(); ctx.enrol(C.arjun); });
after(() => ctx.stop());
const wait = (ms) => new Promise((r) => setTimeout(r, ms));

test('idle timeout ends the session', async () => {
  const c = await ctx.nb().login(C.arjun);
  assert.strictEqual((await c.get('/netbanking/accounts')).status, 200);
  await wait(1500);
  const r = await c.get('/netbanking/accounts');
  assert.strictEqual(r.location, '/netbanking/login');
  assert.match((await c.get('/netbanking/login')).text, /logged out after/);
  assert.ok(ctx.audits(`cust:${C.arjun}`).some((e) => e.action === 'nb.session.idle_timeout'));
});

test('absolute timeout ends even an active session', async () => {
  const c = await ctx.nb().login(C.arjun);
  let r;
  for (let i = 0; i < 8; i++) { await wait(600); r = await c.get('/netbanking/accounts'); if (r.status !== 200) break; }
  assert.strictEqual(r.location, '/netbanking/login');
  assert.ok(ctx.audits(`cust:${C.arjun}`).some((e) => e.action === 'nb.session.absolute_timeout'));
  const row = ctx.D().prepare("SELECT COUNT(*) AS n FROM nb_sessions WHERE customer_id = ? AND end_reason = 'absolute_timeout'").get(C.arjun);
  assert.strictEqual(row.n, 1);
});

test('per-IP rate limit on the login form', async () => {
  ctx.app.locals.nbLoginLimiter.reset();
  const c = ctx.nb();
  const ids = ['50000001', '50000002', '50000003', '50000004', '50000005', '50000006', '50000007'];
  const statuses = [];
  for (const id of ids) statuses.push((await c.post('/netbanking/login', { customerId: id, password: 'Nope@12345' })).status);
  assert.deepStrictEqual(statuses.slice(0, 6), [401, 401, 401, 401, 401, 401]);
  assert.strictEqual(statuses[6], 429);
  assert.ok(ctx.D().prepare("SELECT 1 FROM audit WHERE action = 'nb.login.rate_limited'").get());
});
