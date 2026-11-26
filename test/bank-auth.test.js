'use strict';
// Net banking sign-in: generic errors, QR enrolment, OTP replay, progressive lockout,
// session fixation, logout, server-side session revocation, separate session cookie.
const { test, before, after } = require('node:test');
const assert = require('node:assert');
const totp = require('../lib/totp');
const { setupBank, PW, C } = require('./bank-helpers');

const ctx = setupBank('auth');
before(() => ctx.start());
after(() => ctx.stop());

const GENERIC = 'The Customer ID or password you entered is incorrect.';

test('public pages and the login page render with the strict CSP (no inline script/style)', async () => {
  const c = ctx.nb();
  for (const p of ['/', '/savings-account', '/cards', '/loans', '/deposits', '/rates', '/branches', '/security-centre', '/netbanking/login']) {
    const r = await c.get(p);
    assert.strictEqual(r.status, 200, p);
    assert.doesNotMatch(r.text, /<script(?![^>]*\bsrc=)[^>]*>/i, `${p} inline script`);
    assert.doesNotMatch(r.text, /\sstyle=/i, `${p} inline style`);
    assert.doesNotMatch(r.text, /\son[a-z]+=/i, `${p} inline handler`);
    assert.doesNotMatch(r.text, /fictional|simulated|synthetic|academic|\bfake\b|\bdemo\b/i, `${p} wording`);
    assert.match(r.headers.get('content-security-policy'), /script-src 'self'/);
  }
});

test('unknown Customer ID and wrong password get the same generic answer', async () => {
  const c = ctx.nb();
  ctx.unlock(C.rohan);
  const a = await c.post('/netbanking/login', { customerId: '59999999', password: 'Whatever@123' });
  const b = await c.post('/netbanking/login', { customerId: C.rohan, password: 'Wrong@Password1' });
  assert.strictEqual(a.status, 401);
  assert.strictEqual(b.status, 401);
  assert.ok(a.text.includes(GENERIC) && b.text.includes(GENERIC));
  ctx.unlock(C.rohan);
  ctx.D().prepare('DELETE FROM nb_login_guard').run();
});

test('first login links an authenticator from the QR page, then signs in with a new session id', async () => {
  const c = ctx.nb();
  await c.get('/netbanking/login');
  const before = [...c.cookies.values()].find((k) => k.name === 'nb.sid').value;
  const r = await c.post('/netbanking/login', { customerId: C.fatima, password: PW[C.fatima] });
  assert.strictEqual(r.location, '/netbanking/login/enrol');
  const mid = [...c.cookies.values()].find((k) => k.name === 'nb.sid').value;
  assert.notStrictEqual(mid, before, 'session id regenerated after password');
  const page = await c.get('/netbanking/login/enrol');
  assert.match(page.text, /<img src="data:image\/png;base64,/);
  const secret = page.text.match(/id="secret">([A-Z2-7 ]+)</)[1].replace(/ /g, '');
  // not signed in yet: protected pages still redirect
  assert.strictEqual((await c.get('/netbanking/dashboard')).location, '/netbanking/login');
  const bad = await c.post('/netbanking/login/enrol', { code: '000000' });
  assert.strictEqual(bad.status, 401);
  const ok = await c.post('/netbanking/login/enrol', { code: totp.codeAt(secret, totp.currentStep()) });
  assert.strictEqual(ok.location, '/netbanking/dashboard');
  const after = [...c.cookies.values()].find((k) => k.name === 'nb.sid');
  assert.notStrictEqual(after.value, mid, 'session id regenerated after second factor');
  assert.strictEqual(after.path, '/netbanking', 'customer cookie is scoped to /netbanking');
  const dash = await c.get('/netbanking/dashboard');
  assert.strictEqual(dash.status, 200);
  assert.match(dash.text, /Fatima/);
  const row = ctx.D().prepare('SELECT totp_enabled, totp_secret_enc FROM nb_customers WHERE id = ?').get(C.fatima);
  assert.strictEqual(row.totp_enabled, 1);
  assert.ok(!row.totp_secret_enc.includes(secret), 'authenticator key stored encrypted');
  assert.match(dash.headers.get('cache-control'), /no-store/);
});

test('a one-time code cannot be used twice (replay refused)', async () => {
  ctx.enrol(C.arjun);
  const code = ctx.otp(C.arjun);
  const a = ctx.nb();
  await a.get('/netbanking/login');
  await a.post('/netbanking/login', { customerId: C.arjun, password: PW[C.arjun] });
  await a.get('/netbanking/login/verify');
  assert.strictEqual((await a.post('/netbanking/login/verify', { code })).location, '/netbanking/dashboard');
  const b = ctx.nb();
  await b.get('/netbanking/login');
  await b.post('/netbanking/login', { customerId: C.arjun, password: PW[C.arjun] });
  await b.get('/netbanking/login/verify');
  const again = await b.post('/netbanking/login/verify', { code });
  assert.strictEqual(again.status, 401, 'same code refused');
  assert.ok(ctx.audits(`cust:${C.arjun}`).some((e) => e.action === 'nb.login.otp_failed'));
});

test('progressive lockout: correct password refused while locked, longer lock next time', async () => {
  ctx.enrol(C.meera);
  ctx.unlock(C.meera);
  const c = ctx.nb();
  let r;
  for (let i = 1; i <= 5; i++) r = await c.post('/netbanking/login', { customerId: C.meera, password: `Wrong@Guess${i}` });
  assert.strictEqual(r.status, 423);
  assert.match(r.text, /locked until/);
  const locked = await c.post('/netbanking/login', { customerId: C.meera, password: PW[C.meera] });
  assert.strictEqual(locked.status, 423, 'correct password refused while locked');
  const row1 = ctx.D().prepare('SELECT lock_level, locked_until FROM nb_customers WHERE id = ?').get(C.meera);
  assert.strictEqual(row1.lock_level, 1);
  const first = Date.parse(row1.locked_until) - Date.now();
  assert.ok(first > 4 * 60000 && first <= 5 * 60000, 'first lock ~5 min');
  // lock expires; five more failures lock for longer
  ctx.D().prepare('UPDATE nb_customers SET locked_until = ? WHERE id = ?').run(new Date(Date.now() - 1000).toISOString(), C.meera);
  for (let i = 1; i <= 5; i++) r = await c.post('/netbanking/login', { customerId: C.meera, password: `Wrong@Again${i}` });
  const row2 = ctx.D().prepare('SELECT lock_level, locked_until FROM nb_customers WHERE id = ?').get(C.meera);
  assert.strictEqual(row2.lock_level, 2);
  assert.ok(Date.parse(row2.locked_until) - Date.now() > 14 * 60000, 'second lock ~15 min');
  const acts = ctx.audits(`cust:${C.meera}`).map((e) => e.action);
  assert.ok(acts.includes('nb.login.lockout') && acts.includes('nb.login.locked'));
  ctx.unlock(C.meera);
});

test('unknown Customer IDs lock exactly like real ones (no enumeration through lockout)', async () => {
  const c = ctx.nb();
  let r;
  for (let i = 1; i <= 5; i++) r = await c.post('/netbanking/login', { customerId: '58888888', password: `Wrong@Guess${i}` });
  assert.strictEqual(r.status, 423);
  assert.match(r.text, /locked until/);
  ctx.D().prepare('DELETE FROM nb_login_guard').run();
});

test('logout destroys the session server-side; revoked sessions are signed out', async () => {
  ctx.enrol(C.rohan);
  const a = await ctx.nb().login(C.rohan);
  const b = await ctx.nb().login(C.rohan);
  const sessions = ctx.D().prepare('SELECT id FROM nb_sessions WHERE customer_id = ? AND ended_at IS NULL ORDER BY created_at').all(C.rohan);
  assert.ok(sessions.length >= 2);
  // a revokes b's session from the Security page
  const sec = await a.get('/netbanking/security');
  const bSid = sessions[sessions.length - 1].id;
  const rv = await a.post(`/netbanking/security/sessions/${bSid}/revoke`);
  assert.strictEqual(rv.status, 303);
  assert.match(sec.text, /Active sessions/);
  const bAfter = await b.get('/netbanking/dashboard');
  assert.strictEqual(bAfter.location, '/netbanking/login', 'revoked session is signed out');
  // someone else's session id cannot be revoked
  ctx.enrol(C.ananya);
  const c2 = await ctx.nb().login(C.ananya);
  const foreign = await c2.post(`/netbanking/security/sessions/${sessions[0].id}/revoke`);
  assert.strictEqual(foreign.status, 404);
  // logout
  const out = await a.post('/netbanking/logout');
  assert.strictEqual(out.status, 200);
  assert.match(out.text, /You have logged out/);
  assert.strictEqual((await a.get('/netbanking/dashboard')).location, '/netbanking/login');
  const acts = ctx.audits(`cust:${C.rohan}`).map((e) => e.action);
  for (const x of ['nb.login.success', 'nb.session.revoke', 'nb.logout']) assert.ok(acts.includes(x), x);
});

test('audit entries never contain passwords or personal data', () => {
  const rows = ctx.D().prepare("SELECT detail FROM audit WHERE action LIKE 'nb.%'").all();
  assert.ok(rows.length > 10);
  const { CUSTOMERS } = require('../lib/bank/seed');
  for (const r of rows) {
    for (const c of CUSTOMERS) {
      for (const secret of [c.password, c.mobile, c.pan, c.email]) assert.ok(!r.detail.includes(secret), `sensitive value in audit: ${r.detail}`);
    }
  }
});
