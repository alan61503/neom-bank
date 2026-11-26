'use strict';
/*
 * demo-client.js — a tiny HTTPS client (cookie jar + CSRF + MFA) used by the
 * live red/blue scripts to send REAL requests to the running staff portal on 127.0.0.1.
 * Self-signed localhost certificate, so certificate verification is disabled for
 * this loopback-only target. Nothing here talks to anything but this app.
 *
 * MFA note: admin sign-in needs a TOTP code. Exactly like the presenter helper
 * `npm run totp -- admin`, this reads the user's secret from the local DB file
 * and computes the current code — i.e. it stands in for the presenter's phone.
 */
const https = require('node:https');
const { URL } = require('node:url');

const BASE = process.env.KAVERI_DEMO_URL || 'https://127.0.0.1:9445';

function raw(method, path, { headers = {}, body = null } = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(path, BASE);
    const req = https.request({
      method, hostname: u.hostname, port: u.port, path: u.pathname + u.search,
      headers, rejectUnauthorized: false,
    }, (res) => {
      let data = '';
      res.on('data', (c) => { data += c; });
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: data, location: res.headers.location || null }));
    });
    req.on('error', reject);
    if (body != null) req.write(body);
    req.end();
  });
}

class Client {
  constructor() { this.cookies = {}; this.token = null; }

  get cookieHeader() { return Object.entries(this.cookies).map(([k, v]) => `${k}=${v}`).join('; '); }

  absorb(res) {
    const sc = res.headers['set-cookie'];
    if (sc) for (const c of sc) { const nv = c.split(';')[0]; const i = nv.indexOf('='); if (i > 0) this.cookies[nv.slice(0, i)] = nv.slice(i + 1); }
    const m = String(res.body).match(/name="csrf-token" content="([0-9a-f]+)"/) || String(res.body).match(/name="_csrf" value="([0-9a-f]+)"/);
    if (m) this.token = m[1];
    return res;
  }

  async get(path) { return this.absorb(await raw('GET', path, { headers: this.cookieHeader ? { cookie: this.cookieHeader } : {} })); }

  async csrf() { if (!this.token) await this.get('/staff/login'); return this.token; }

  async post(path, form = {}) {
    const body = new URLSearchParams();
    body.append('_csrf', await this.csrf());
    for (const [k, v] of Object.entries(form)) if (v != null) body.append(k, String(v));
    const headers = { 'content-type': 'application/x-www-form-urlencoded' };
    if (this.cookieHeader) headers.cookie = this.cookieHeader;
    return this.absorb(await raw('POST', path, { headers, body: body.toString() }));
  }

  async json(path, data = {}) {
    const headers = { 'content-type': 'application/json', accept: 'application/json', 'x-csrf-token': await this.csrf() };
    if (this.cookieHeader) headers.cookie = this.cookieHeader;
    const res = await raw('POST', path, { headers, body: JSON.stringify(data) });
    this.absorb(res);
    let parsed = null; try { parsed = JSON.parse(res.body); } catch { /* non-JSON */ }
    return { status: res.status, body: parsed, location: res.location };
  }
}

/** Sign in as admin over real HTTPS, completing the TOTP step via the local secret. */
async function loginAdmin(client, { username = 'admin', password = 'ChangeMe!Admin1' } = {}) {
  const db = require('../lib/db');
  const totp = require('../lib/totp');
  const d = db.get();
  try { d.exec('PRAGMA busy_timeout = 4000;'); } catch { /* ignore */ }
  // Clear replay/lockout state for a repeatable demo (same arrange step the tests use).
  d.prepare('UPDATE users SET mfa_last_step = 0, failed_attempts = 0, locked_until = NULL WHERE username = ?').run(username);

  await client.get('/staff/login');
  let r = await client.post('/staff/login', { username, password });
  if (r.location === '/staff/mfa/setup') {
    await client.get('/staff/mfa/setup'); // server generates + stores the pending secret
    const row = d.prepare('SELECT mfa_pending_secret FROM users WHERE username = ?').get(username);
    r = await client.post('/staff/mfa/setup', { code: totp.codeAt(row.mfa_pending_secret, totp.currentStep()) });
  } else if (r.location === '/staff/mfa') {
    await client.get('/staff/mfa');
    const row = d.prepare('SELECT mfa_secret FROM users WHERE username = ?').get(username);
    r = await client.post('/staff/mfa', { code: totp.codeAt(row.mfa_secret, totp.currentStep()) });
  }
  if (r.location !== '/staff') throw new Error(`admin sign-in failed (status ${r.status}, location ${r.location}). Is the server running and seeded?`);
  await client.get('/staff'); // refresh CSRF for the regenerated session
  return client;
}

// --- small pretty-printing helpers shared by the demo scripts -----------------
const c = {
  dim: (s) => `\x1b[2m${s}\x1b[0m`, bold: (s) => `\x1b[1m${s}\x1b[0m`,
  red: (s) => `\x1b[31m${s}\x1b[0m`, green: (s) => `\x1b[32m${s}\x1b[0m`,
  yellow: (s) => `\x1b[33m${s}\x1b[0m`, cyan: (s) => `\x1b[36m${s}\x1b[0m`,
};
function hr(title) { console.log(`\n${c.bold('── ' + title + ' ' + '─'.repeat(Math.max(0, 60 - title.length)))}`); }
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

module.exports = { Client, loginAdmin, raw, BASE, c, hr, sleep };
