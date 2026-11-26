'use strict';
// Console security over HTTP: CSRF, CSP, lockout, rate limiting, session regeneration,
// TOTP MFA (incl. replay), RBAC, hash-chained audit log, DB inspector access.
const { test, before, after } = require('node:test');
const assert = require('node:assert');
const { setup, SECRETS } = require('./helpers');
const totp = require('../lib/totp');

const ctx = setup('security');
before(() => ctx.start());
after(() => ctx.stop());
const resetLimiter = () => ctx.app.locals.loginLimiter.reset();

test('CSP is strict: self-only scripts and styles, no unsafe-inline, frame-ancestors none', async () => {
  const r = await ctx.client().get('/staff');
  const csp = r.headers.get('content-security-policy');
  assert.match(csp, /script-src 'self'/);
  assert.match(csp, /style-src 'self'/);
  assert.match(csp, /frame-ancestors 'none'/);
  assert.ok(!/unsafe-inline|unsafe-eval/.test(csp));
  assert.ok(!r.headers.get('x-powered-by'));
});

test('no inline <script> or style= attributes in rendered pages', async () => {
  const c = ctx.client();
  for (const p of ['/staff', '/staff/network', '/staff/soc', '/staff/risks?pov=red', '/staff/login', '/staff/phish']) {
    const r = await c.get(p);
    assert.ok(!/<script>(?!<\/script>)|<script(?![^>]*src=)[^>]*>/.test(r.text), `${p} has inline script`);
    assert.ok(!/\sstyle="/.test(r.text), `${p} has inline style attribute`);
  }
});

test('CSRF: POST without a token is refused with 403 and logged', async () => {
  const c = ctx.client();
  await c.get('/staff/firewall');
  const r = await c.post('/staff/firewall', { src: 'internet', dst: 'cloudfront', proto: 'TCP', port: 443 }, { csrf: false });
  assert.strictEqual(r.status, 403);
  assert.match(r.text, /CSRF/);
  assert.ok(ctx.db.recentAudit(5).some((a) => a.action === 'security.csrf_blocked'));
});

test('CSRF: a token from another session is refused', async () => {
  const a = ctx.client(); const b = ctx.client();
  const tokenA = await a.csrf(); await b.csrf();
  b.token = tokenA;
  const r = await b.post('/staff/firewall', { src: 'internet', dst: 'cloudfront', proto: 'TCP', port: 443 });
  assert.strictEqual(r.status, 403);
});

test('CSRF: JSON API requires the X-CSRF-Token header', async () => {
  const c = ctx.client(); await c.csrf();
  const r = await c.req('/staff/api/packet', { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json' }, body: '{"src":"internet","dst":"cloudfront","proto":"TCP","port":443}' });
  assert.strictEqual(r.status, 403);
  const ok = await c.json('/staff/api/packet', { src: 'internet', dst: 'cloudfront', proto: 'TCP', port: 443 });
  assert.strictEqual(ok.status, 200);
});

test('login: session id is regenerated after sign-in (anti-fixation)', async () => {
  resetLimiter();
  const c = ctx.client();
  await c.csrf();
  const before = c.cookie;
  await c.post('/staff/login', { username: 'viewer', password: 'ChangeMe!View1' });
  assert.ok(c.cookie && c.cookie !== before, 'new session cookie issued');
  const page = await c.get('/staff');
  assert.match(page.text, /Read-only reviewer/);
});

test('cookie flags: HttpOnly and SameSite=Strict', async () => {
  const r = await ctx.client().req('/staff/login');
  const sc = r.headers.get('set-cookie');
  assert.match(sc, /HttpOnly/i);
  assert.match(sc, /SameSite=Strict/i);
});

test('lockout: 5 wrong passwords lock the account; even the right password is then refused (423)', async () => {
  resetLimiter();
  ctx.db.get().prepare('UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE username = ?').run('dpo');
  const c = ctx.client();
  let r;
  for (let k = 0; k < 5; k++) r = await c.post('/staff/login', { username: 'dpo', password: 'wrong' });
  assert.strictEqual(r.status, 423);
  r = await c.post('/staff/login', { username: 'dpo', password: 'ChangeMe!Dpo1' });
  assert.strictEqual(r.status, 423);
  assert.match(r.text, /locked/i);
  const u = ctx.db.getUser('dpo');
  assert.ok(Date.parse(u.locked_until) > Date.now());
  assert.ok(ctx.db.recentAudit(20).some((a) => a.action === 'auth.lockout'));
});

test('admin can unlock a locked account', async () => {
  const admin = await ctx.client().login('admin');
  const id = ctx.db.getUser('dpo').id;
  const r = await admin.post(`/staff/security/users/${id}/unlock`);
  assert.strictEqual(r.status, 302);
  assert.strictEqual(ctx.db.getUser('dpo').locked_until, null);
});

test('rate limiting: too many sign-in attempts from one IP get HTTP 429', async () => {
  resetLimiter();
  const c = ctx.client();
  let last;
  for (let k = 0; k < 22; k++) last = await c.post('/staff/login', { username: `nobody${k}`, password: 'x' });
  assert.strictEqual(last.status, 429);
  assert.ok(last.headers.get('retry-after'));
  resetLimiter();
});

test('MFA: admin with the right password is NOT signed in until the TOTP step', async () => {
  resetLimiter();
  const c = ctx.client();
  const r = await c.post('/staff/login', { username: 'admin', password: 'ChangeMe!Admin1' });
  assert.strictEqual(r.location, '/staff/mfa');
  const audit = await c.get('/staff/audit');
  assert.strictEqual(audit.status, 302, 'protected page still requires sign-in');
  await c.get('/staff/mfa');
  const bad = await c.post('/staff/mfa', { code: '000000' });
  assert.strictEqual(bad.status, 401);
});

test('MFA: a valid code signs in; the same code cannot be replayed', async () => {
  resetLimiter();
  ctx.db.get().prepare('UPDATE users SET mfa_last_step = 0 WHERE username = ?').run('admin');
  const code = totp.codeAt(SECRETS.admin, totp.currentStep());
  const c1 = ctx.client();
  await c1.post('/staff/login', { username: 'admin', password: 'ChangeMe!Admin1' });
  await c1.get('/staff/mfa');
  assert.strictEqual((await c1.post('/staff/mfa', { code })).location, '/staff');
  const c2 = ctx.client();
  await c2.post('/staff/login', { username: 'admin', password: 'ChangeMe!Admin1' });
  await c2.get('/staff/mfa');
  assert.strictEqual((await c2.post('/staff/mfa', { code })).status, 401, 'replayed code refused');
});

test('MFA enrolment: unenrolled admin gets a QR code and enrols with the pending secret', async () => {
  resetLimiter();
  const admin = await ctx.client().login('admin');
  const id = ctx.db.getUser('dpo').id;
  await admin.post(`/staff/security/users/${id}/mfa-reset`);
  assert.strictEqual(ctx.db.getUser('dpo').mfa_enabled, 0);
  const c = ctx.client();
  assert.strictEqual((await c.post('/staff/login', { username: 'dpo', password: 'ChangeMe!Dpo1' })).location, '/staff/mfa/setup');
  const page = await c.get('/staff/mfa/setup');
  assert.match(page.text, /data:image\/png;base64/);
  const secret = ctx.db.getUser('dpo').mfa_pending_secret;
  assert.ok(secret);
  const r = await c.post('/staff/mfa/setup', { code: totp.codeAt(secret, totp.currentStep()) });
  assert.strictEqual(r.location, '/staff');
  const u = ctx.db.getUser('dpo');
  assert.strictEqual(u.mfa_enabled, 1);
  assert.strictEqual(u.mfa_pending_secret, null);
  // restore the known secret for later tests
  ctx.db.get().prepare('UPDATE users SET mfa_secret = ?, mfa_last_step = 0 WHERE username = ?').run(SECRETS.dpo, 'dpo');
});

test('RBAC: viewer cannot launch SOC scenarios or open the DB inspector (403, logged)', async () => {
  const v = await ctx.client().login('viewer');
  assert.strictEqual((await v.post('/staff/soc/launch', { scenario: 'portscan' })).status, 403);
  assert.strictEqual((await v.get('/staff/admin/db')).status, 403);
  assert.strictEqual((await v.post('/staff/soc/clear')).status, 403);
  assert.ok(ctx.db.recentAudit(10).some((a) => a.action === 'rbac.denied' && a.actor === 'viewer'));
});

test('RBAC: DPO cannot open the SQLi test range or launch SOC scenarios (admin-only)', async () => {
  const d = await ctx.client().login('dpo');
  assert.strictEqual((await d.get('/staff/lab/sqli')).status, 403);
  assert.strictEqual((await d.post('/staff/soc/launch', { scenario: 'portscan' })).status, 403);
});

test('RBAC: anonymous users are sent to sign in for protected actions', async () => {
  const c = ctx.client();
  const r = await c.post('/staff/soc/launch', { scenario: 'portscan' });
  assert.strictEqual(r.status, 302);
  assert.strictEqual(r.location, '/staff/login');
  assert.strictEqual((await c.get('/staff/audit')).location, '/staff/login');
});

test('input validation: bad values are rejected server-side', async () => {
  const c = ctx.client();
  const r = await c.post('/staff/firewall', { src: 'internet', dst: "data' OR 1=1", proto: 'TCP', port: 443 });
  assert.strictEqual(r.status, 302, 'invalid zone rejected');
  const j = await c.json('/staff/api/packet', { src: 'internet', dst: 'cloudfront', proto: 'TCP', port: 99999 });
  assert.strictEqual(j.status, 400);
  const k = await c.json('/staff/api/packet', { src: 'internet', dst: 'cloudfront', proto: 'TCP', port: 443, srcIp: '999.1.1.1' });
  assert.strictEqual(k.status, 400);
});

test('audit chain: verifies intact, detects a silent edit at the exact row, and restores', async () => {
  const admin = await ctx.client().login('admin');
  assert.ok(ctx.db.verifyAudit().ok);
  await admin.post('/staff/audit/tamper');
  const v = ctx.db.verifyAudit();
  assert.strictEqual(v.ok, false);
  assert.ok(v.brokenAt > 0);
  const page = await admin.post('/staff/audit/verify');
  assert.match(page.text, /TAMPERED/);
  await admin.post('/staff/audit/untamper');
  assert.ok(ctx.db.verifyAudit().ok);
});

test('audit chain: deleting a row breaks the prev_hash link', () => {
  const d = ctx.db.get();
  const mid = d.prepare('SELECT id FROM audit ORDER BY id LIMIT 1 OFFSET 2').get().id;
  const row = d.prepare('SELECT * FROM audit WHERE id = ?').get(mid);
  d.prepare('DELETE FROM audit WHERE id = ?').run(mid);
  const v = ctx.db.verifyAudit();
  assert.strictEqual(v.ok, false);
  assert.match(v.reason, /prev_hash/);
  d.prepare('INSERT INTO audit (id, at, actor, role, action, detail, prev_hash, hash) VALUES (?,?,?,?,?,?,?,?)')
    .run(row.id, row.at, row.actor, row.role, row.action, row.detail, row.prev_hash, row.hash);
  assert.ok(ctx.db.verifyAudit().ok);
});

test('DB inspector (admin): shows scrypt hashes, truncated TOTP secrets and highlights changes', async () => {
  const admin = await ctx.client().login('admin');
  const r = await admin.get('/staff/admin/db?table=users');
  assert.strictEqual(r.status, 200);
  assert.match(r.text, /scrypt\$/);
  assert.ok(!r.text.includes(SECRETS.admin), 'full TOTP secret never displayed');
  const t = await admin.get('/staff/admin/db?table=iot_devices');
  assert.match(t.text, /CAM-03/);
});

test('logout ends the session', async () => {
  const v = await ctx.client().login('viewer');
  await v.post('/staff/logout');
  const page = await v.get('/staff');
  assert.match(page.text, /Not signed in/);
});
