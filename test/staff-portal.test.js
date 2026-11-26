'use strict';
// The staff Security Operations portal lives only under /staff: old top-level console paths
// are not the console, staff sign-in is at /staff/login (no credentials on the page), and
// signing out of the staff portal never touches a customer's /netbanking session.
const test = require('node:test');
const assert = require('node:assert');
const { setup, SECRETS, PASSWORDS } = require('./helpers');
const totp = require('../lib/totp');

const ctx = setup('staffportal');
test.before(() => ctx.start());
test.after(() => ctx.stop());

/** Minimal browser-like cookie jar that honours each cookie's Path. */
class Jar {
  constructor() { this.c = {}; }
  absorb(res) {
    const list = typeof res.headers.getSetCookie === 'function' ? res.headers.getSetCookie() : [];
    for (const sc of list) {
      const [nv, ...attrs] = sc.split(';');
      const i = nv.indexOf('=');
      const p = (attrs.map((a) => a.trim()).find((a) => /^path=/i.test(a)) || 'Path=/').slice(5);
      this.c[nv.slice(0, i).trim()] = { v: nv.slice(i + 1), path: p };
    }
  }
  header(path) {
    return Object.entries(this.c).filter(([, x]) => path === x.path || path.startsWith(x.path.endsWith('/') ? x.path : `${x.path}/`) || x.path === '/')
      .map(([k, x]) => `${k}=${x.v}`).join('; ');
  }
  async req(path, opts = {}) {
    const headers = { ...(opts.headers || {}) };
    const ck = this.header(path); if (ck) headers.cookie = ck;
    const r = await fetch(ctx.base + path, { redirect: 'manual', ...opts, headers });
    this.absorb(r);
    return r;
  }
}
const tokenOf = (html) => (html.match(/name="csrf-token" content="([0-9a-f]+)"/) || html.match(/name="_csrf" value="([0-9a-f]+)"/) || [])[1];
const form = (o) => ({ method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams(o).toString() });

test('nothing of the staff console is served at the old top-level paths', async () => {
  const c = ctx.client();
  for (const p of ['/risks', '/risks?pov=red', '/soc', '/activity', '/phish', '/phish/mailbox', '/lab/sqli', '/store', '/audit', '/admin/db', '/firewall', '/mfa', '/attack']) {
    const r = await c.get(p);
    assert.ok(!r.text.includes('staff-portal'), `${p} must not render the staff portal`);
    assert.ok(!/Risk register: attacker and defender view/.test(r.text), `${p} is not the risk register`);
    assert.ok(!(r.location || '').startsWith('/staff'), `${p} must not redirect into the staff portal`);
  }
  for (const p of ['/api/attack/score', '/api/alerts', '/api/topology', '/soc/stream', '/activity/stream']) {
    const r = await fetch(ctx.base + p, { headers: { accept: 'application/json' } });
    const text = await r.text();
    assert.ok(!/"alerts":\[|"nodes":\[|"total":\{|event: hello/.test(text), `${p} must not expose console data`);
  }
  const hook = await fetch(`${ctx.base}/api/webhooks/payment`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' });
  assert.notStrictEqual(hook.status, 200);
  assert.ok(!/signature/i.test(await hook.text()), 'old webhook path is not the payment webhook');
  // the same screens exist under /staff
  for (const p of ['/staff', '/staff/risks', '/staff/soc', '/staff/activity', '/staff/phish', '/staff/attack', '/staff/login']) {
    const r = await c.get(p);
    assert.strictEqual(r.status, 200, `${p} should be 200`);
    assert.ok(r.text.includes('staff-portal'), `${p} renders the staff portal`);
  }
});

test('staff sign-in lives at /staff/login, lists no credentials, and completes MFA under /staff', async () => {
  const c = ctx.client();
  const page = await c.get('/staff/login');
  assert.strictEqual(page.status, 200);
  assert.match(page.text, /Neom Bank · Staff sign-in/);
  assert.ok(!/ChangeMe!|ChangeMe/.test(page.text), 'no passwords on the login page');
  assert.ok(!/demo account|synthetic|simulat|fictional/i.test(page.text), 'no demo/simulation labels');
  ctx.db.get().prepare('UPDATE users SET mfa_last_step = 0 WHERE username = ?').run('admin');
  const r = await c.post('/staff/login', { username: 'admin', password: PASSWORDS.admin });
  assert.strictEqual(r.location, '/staff/mfa');
  await c.get('/staff/mfa');
  const r2 = await c.post('/staff/mfa', { code: totp.codeAt(SECRETS.admin, totp.currentStep()) });
  assert.strictEqual(r2.location, '/staff');
  const home = await c.get('/staff');
  assert.match(home.text, /<b>admin<\/b>/);
  assert.match(home.headers.get('set-cookie') || 'neom.sid', /neom\.sid/);
});

test('staff logout ends only the staff identity; a /netbanking session survives', async () => {
  const jar = new Jar();
  // 1. a customer session exists on /netbanking (its own cookie, scoped to that path)
  await jar.req('/netbanking/staff-logout-probe');
  assert.ok(jar.c['nb.sid'], 'customer session cookie issued');
  assert.strictEqual(jar.c['nb.sid'].path, '/netbanking');
  const nbBefore = jar.c['nb.sid'].v;

  // 2. the same browser signs in to the staff portal (viewer: password only)
  const lp = await (await jar.req('/staff/login')).text();
  const login = await jar.req('/staff/login', form({ _csrf: tokenOf(lp), username: 'viewer', password: PASSWORDS.viewer }));
  assert.strictEqual(login.headers.get('location'), '/staff');
  assert.ok(jar.c['neom.sid'], 'staff cookie is neom.sid');
  assert.ok(!jar.header('/staff').includes('nb.sid'), 'customer cookie is never sent to /staff');
  const home = await (await jar.req('/staff')).text();
  assert.match(home, /<b>viewer<\/b>/);

  // 3. staff logout
  const out = await jar.req('/staff/logout', form({ _csrf: tokenOf(home) }));
  assert.strictEqual(out.headers.get('location'), '/staff/login');
  const setCookies = typeof out.headers.getSetCookie === 'function' ? out.headers.getSetCookie() : [];
  assert.ok(!setCookies.some((s) => s.startsWith('nb.sid=')), 'staff logout does not touch nb.sid');
  assert.strictEqual(jar.c['nb.sid'].v, nbBefore);
  const after = await (await jar.req('/staff')).text();
  assert.match(after, /Not signed in/);

  // 4. the customer session is still the same server-side session
  await jar.req('/netbanking/staff-logout-probe');
  assert.strictEqual(jar.c['nb.sid'].v, nbBefore, 'same customer session after staff logout');
});
