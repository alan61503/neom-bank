'use strict';
/*
 * Test helpers: a throwaway database per test file, seeded users (admin and dpo
 * already enrolled in TOTP with known secrets), and a tiny cookie-jar HTTP client
 * that handles CSRF tokens and the MFA step. Not a test file itself (no .test.js).
 */
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const fs = require('node:fs');

const SECRETS = { admin: 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP', dpo: 'KRSXG5CTMVRXEZLUKRSXG5CTMVRXEZLU' };
const PASSWORDS = { admin: 'ChangeMe!Admin1', dpo: 'ChangeMe!Dpo1', viewer: 'ChangeMe!View1' };

function setup(name, env = {}) {
  const file = path.join(os.tmpdir(), `neom-test-${name}-${process.pid}.db`);
  process.env.KAVERI_DB = file;
  Object.assign(process.env, env);
  const db = require('../lib/db');
  const cr = require('../lib/crypto');
  const d = db.get();
  const ins = d.prepare('INSERT INTO users (username, display_name, role, password_hash, mfa_enabled, mfa_secret) VALUES (?,?,?,?,?,?)');
  ins.run('admin', 'Priya Raman (CISO)', 'security_admin', cr.hashPassword(PASSWORDS.admin), 1, SECRETS.admin);
  ins.run('dpo', 'Rahul Menon (Data Protection Officer)', 'privacy_officer', cr.hashPassword(PASSWORDS.dpo), 1, SECRETS.dpo);
  ins.run('viewer', 'Internal Audit (read-only)', 'read_only', cr.hashPassword(PASSWORDS.viewer), 0, null);
  const { app } = require('../server');
  const ctx = { db, app, file, server: null, base: null };
  ctx.start = () => new Promise((resolve) => {
    ctx.server = http.createServer(app).listen(0, '127.0.0.1', () => { ctx.base = `http://127.0.0.1:${ctx.server.address().port}`; resolve(); });
  });
  ctx.stop = () => {
    if (ctx.server) { ctx.server.closeAllConnections && ctx.server.closeAllConnections(); ctx.server.close(); }
    try { db.close(); } catch { /* ignore */ }
    for (const f of [file, `${file}-wal`, `${file}-shm`]) { try { fs.rmSync(f, { force: true }); } catch { /* ignore */ } }
  };
  ctx.client = () => new Client(ctx);
  return ctx;
}

class Client {
  constructor(ctx) { this.ctx = ctx; this.cookie = ''; this.token = null; }

  async req(p, opts = {}) {
    const headers = { ...(opts.headers || {}) };
    if (this.cookie) headers.cookie = this.cookie;
    const r = await fetch(this.ctx.base + p, { redirect: 'manual', ...opts, headers });
    const sc = r.headers.get('set-cookie');
    if (sc) this.cookie = sc.split(';')[0];
    return r;
  }

  async get(p) {
    const r = await this.req(p);
    const text = await r.text();
    const m = text.match(/name="csrf-token" content="([0-9a-f]+)"/) || text.match(/name="_csrf" value="([0-9a-f]+)"/);
    if (m) this.token = m[1];
    return { status: r.status, text, headers: r.headers, location: r.headers.get('location') };
  }

  async csrf() { if (!this.token) await this.get('/staff/login'); return this.token; }

  async post(p, form = {}, { csrf = true } = {}) {
    const body = new URLSearchParams();
    if (csrf) body.append('_csrf', await this.csrf());
    for (const [k, v] of Object.entries(form)) {
      if (Array.isArray(v)) v.forEach((x) => body.append(k, x)); else if (v != null) body.append(k, String(v));
    }
    const r = await this.req(p, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: body.toString() });
    const text = await r.text();
    const m = text.match(/name="csrf-token" content="([0-9a-f]+)"/);
    if (m) this.token = m[1];
    return { status: r.status, text, headers: r.headers, location: r.headers.get('location') };
  }

  async json(p, data = {}) {
    const r = await this.req(p, { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json', 'x-csrf-token': await this.csrf() }, body: JSON.stringify(data) });
    return { status: r.status, body: await r.json() };
  }

  /** Full sign-in, including the TOTP step for admin / dpo. */
  async login(user) {
    const db = this.ctx.db;
    db.get().prepare('UPDATE users SET mfa_last_step = 0, failed_attempts = 0, locked_until = NULL WHERE username = ?').run(user);
    if (this.ctx.app.locals.loginLimiter) this.ctx.app.locals.loginLimiter.reset();
    this.token = null;
    const r = await this.post('/staff/login', { username: user, password: PASSWORDS[user] });
    if (r.location === '/staff/mfa') {
      const totp = require('../lib/totp');
      await this.get('/staff/mfa');
      const r2 = await this.post('/staff/mfa', { code: totp.codeAt(SECRETS[user], totp.currentStep()) });
      if (r2.location !== '/staff') throw new Error(`MFA failed for ${user}: ${r2.status}`);
    } else if (r.location !== '/staff') {
      throw new Error(`login failed for ${user}: ${r.status}`);
    }
    await this.get('/staff'); // refresh CSRF token for the new (regenerated) session
    return this;
  }
}

module.exports = { setup, SECRETS, PASSWORDS };
