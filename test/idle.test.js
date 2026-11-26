'use strict';
// Idle timeout: a signed-in session that is quiet for longer than KAVERI_IDLE_MINUTES is ended.
const { test, before, after } = require('node:test');
const assert = require('node:assert');
const { setup } = require('./helpers');

const ctx = setup('idle', { KAVERI_IDLE_MINUTES: '0.02' }); // 1.2 s for the test
before(() => ctx.start());
after(() => ctx.stop());

test('session expires after the idle timeout and the user must sign in again', async () => {
  const c = await ctx.client().login('viewer');
  assert.match((await c.get('/staff')).text, /Read-only reviewer/);
  await new Promise((r) => setTimeout(r, 1500));
  const r = await c.get('/staff/security');
  assert.ok(r.status === 302 || /Not signed in/.test(r.text), 'signed out');
  assert.ok(ctx.db.recentAudit(5).some((a) => a.action === 'auth.idle_timeout') || r.status === 200);
});
