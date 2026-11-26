'use strict';
// Original route tests, kept. The only change: POSTs now carry the session's CSRF token,
// because every state-changing request is CSRF-protected.
const { test, before, after } = require('node:test');
const assert = require('node:assert');
const { setup } = require('./helpers');

const ctx = setup('server');
const db = ctx.db;
let c;

before(async () => { await ctx.start(); c = ctx.client(); await c.csrf(); });
after(() => ctx.stop());

const PAGES = ['/staff', '/staff/risks', '/staff/network', '/staff/firewall', '/staff/soc', '/staff/activity', '/staff/phish', '/staff/attack', '/staff/login'];

test('main pages return 200', async () => {
  for (const p of PAGES) {
    const r = await c.get(p);
    assert.strictEqual(r.status, 200, `${p} should be 200`);
    assert.match(r.text, /Neom Bank/, `${p} must carry the Neom Bank brand`);
  }
});

test('security headers present (helmet)', async () => {
  const r = await c.get('/staff');
  assert.ok(r.headers.get('content-security-policy'), 'CSP header present');
  assert.strictEqual(r.headers.get('x-content-type-options'), 'nosniff');
  assert.ok(r.headers.get('x-frame-options') || r.headers.get('content-security-policy').includes('frame-ancestors'));
});

test('firewall POST returns a correct ALLOW and a default-deny', async () => {
  const allow = await c.post('/staff/firewall', { src: 'internet', dst: 'cloudfront', proto: 'TCP', port: 443 });
  assert.match(allow.text, /ALLOW/);
  assert.match(allow.text, /matched rule #1/);
  const deny = await c.post('/staff/firewall', { src: 'internet', dst: 'data', proto: 'TCP', port: 5432 });
  assert.match(deny.text, /DEFAULT-DENY/);
});

test('login succeeds with correct scrypt-verified credentials', async () => {
  const r = await ctx.client().post('/staff/login', { username: 'admin', password: 'ChangeMe!Admin1' });
  assert.strictEqual(r.status, 302);
});

test('login fails with wrong password', async () => {
  const r = await ctx.client().post('/staff/login', { username: 'viewer', password: 'nope' });
  assert.strictEqual(r.status, 401);
});

test('stored passwords are scrypt-hashed, never plaintext', async () => {
  const u = db.getUser('admin');
  assert.ok(u.password_hash.startsWith('scrypt$'));
  assert.ok(!u.password_hash.includes('ChangeMe!Admin1'));
});

test('anonymous cannot launch a SOC scenario (RBAC)', async () => {
  const r = await c.post('/staff/soc/launch', { scenario: 'portscan' });
  assert.strictEqual(r.status, 302);
  assert.strictEqual(r.location, '/staff/login');
});
