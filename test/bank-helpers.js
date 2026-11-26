'use strict';
/*
 * Helpers for the net banking tests: a throwaway database per test file (via
 * test/helpers.js setup), customers enrolled in TOTP with known keys, and an HTTP
 * client with a real cookie jar (respects cookie paths, so the staff session and
 * the /netbanking session are kept apart exactly as a browser would).
 */
const totp = require('../lib/totp');
const u = require('../lib/bank/util');
const { CUSTOMERS } = require('../lib/bank/seed');
const { setup } = require('./helpers');

const PW = Object.fromEntries(CUSTOMERS.map((c) => [c.id, c.password]));
const SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
const C = { ananya: '51204471', rohan: '51209388', kavya: '51213042', arjun: '51217756', meera: '51221604', vikram: '51226819', fatima: '51230527' };

function setupBank(name, env = {}) {
  const ctx = setup(`bank-${name}`, env);
  const D = () => ctx.db.get();
  ctx.D = D;
  /** Link an authenticator with a known key (what the QR enrolment does). */
  ctx.enrol = (cid, secret = SECRET) => D().prepare('UPDATE nb_customers SET totp_enabled = 1, totp_secret_enc = ?, totp_pending_enc = NULL, totp_last_step = 0 WHERE id = ?').run(u.seal(secret), cid);
  /** A fresh valid code (clears the replay marker first so tests can authorise many actions quickly). */
  ctx.otp = (cid, secret = SECRET) => { D().prepare('UPDATE nb_customers SET totp_last_step = 0 WHERE id = ?').run(cid); return totp.codeAt(secret, totp.currentStep()); };
  ctx.unlock = (cid) => { D().prepare('UPDATE nb_customers SET failed_attempts = 0, lock_level = 0, locked_until = NULL WHERE id = ?').run(cid); if (ctx.app.locals.nbLoginLimiter) ctx.app.locals.nbLoginLimiter.reset(); };
  ctx.balance = (cid, type = 'SAVINGS') => D().prepare('SELECT balance_paise FROM nb_accounts WHERE customer_id = ? AND type = ? ORDER BY id LIMIT 1').get(cid, type).balance_paise;
  ctx.account = (cid, type = 'SAVINGS') => D().prepare('SELECT * FROM nb_accounts WHERE customer_id = ? AND type = ? ORDER BY id LIMIT 1').get(cid, type);
  ctx.setBalance = (cid, paise, type = 'SAVINGS') => {
    // keep the ledger balanced: move the difference against inward clearing
    const a = ctx.account(cid, type);
    const diff = paise - a.balance_paise;
    if (!diff) return;
    const L = require('../lib/bank/ledger');
    L.tx(D(), () => L.post(D(), { ref: u.ref('ADJ', 8), legs: diff > 0
      ? [{ accountId: L.glId(D(), 'INWARD'), dir: 'DR', amount: diff, channel: 'SYS', narration: 'test top-up' }, { accountId: a.id, dir: 'CR', amount: diff, channel: 'SYS', narration: 'test top-up' }]
      : [{ accountId: a.id, dir: 'DR', amount: -diff, channel: 'SYS', narration: 'test adjust' }, { accountId: L.glId(D(), 'INWARD'), dir: 'CR', amount: -diff, channel: 'SYS', narration: 'test adjust' }] }));
  };
  ctx.audits = (actor) => D().prepare('SELECT * FROM audit WHERE actor = ? ORDER BY id').all(actor);
  ctx.nb = () => new Jar(ctx);
  ctx.payee = (from, toCid, { cooling = false } = {}) => {
    const t = ctx.account(toCid);
    const name = CUSTOMERS.find((c) => c.id === toCid).name;
    const now = Date.now();
    const info = D().prepare(`INSERT INTO nb_beneficiaries (customer_id, kind, nickname, name, account_enc, account_last4, ifsc, bank_name, target_account_id, status, created_at, activated_at, cooling_until)
      VALUES (?, 'NEOM', ?, ?, ?, ?, 'NEOM0000101', 'Neom Bank', ?, 'ACTIVE', ?, ?, ?)`).run(from, name.split(' ')[0], name, u.seal(t.number), t.number.slice(-4), t.id,
      new Date(now - 3 * 86400000).toISOString(), new Date(now - (cooling ? 0 : 3 * 86400000)).toISOString(), new Date(now + (cooling ? 86400000 : -2 * 86400000)).toISOString());
    return Number(info.lastInsertRowid);
  };
  return ctx;
}

class Jar {
  constructor(ctx) { this.ctx = ctx; this.cookies = new Map(); this.tokens = {}; }

  scope(p) { return p.startsWith('/netbanking') ? 'nb' : 'site'; }

  cookieHeader(p) {
    return [...this.cookies.values()].filter((c) => c.path === '/' || p === c.path || p.startsWith(`${c.path.replace(/\/$/, '')}/`))
      .map((c) => `${c.name}=${c.value}`).join('; ');
  }

  store(r) {
    const list = typeof r.headers.getSetCookie === 'function' ? r.headers.getSetCookie() : [r.headers.get('set-cookie')].filter(Boolean);
    for (const sc of list) {
      const [pair, ...attrs] = sc.split(';').map((s) => s.trim());
      const i = pair.indexOf('=');
      const name = pair.slice(0, i);
      const value = pair.slice(i + 1);
      const pathAttr = attrs.find((a) => /^path=/i.test(a));
      const path = pathAttr ? pathAttr.slice(5) : '/';
      const expired = attrs.some((a) => /^expires=Thu, 01 Jan 1970/i.test(a)) || value === '';
      if (expired) this.cookies.delete(`${name}|${path}`); else this.cookies.set(`${name}|${path}`, { name, value, path });
    }
  }

  async raw(p, opts = {}) {
    const headers = { 'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/130.0', ...(opts.headers || {}) };
    const ck = this.cookieHeader(p.split('?')[0]);
    if (ck) headers.cookie = ck;
    const r = await fetch(this.ctx.base + p, { redirect: 'manual', ...opts, headers });
    this.store(r);
    return r;
  }

  grab(p, text) {
    const m = text.match(/name="csrf-token" content="([0-9a-f]+)"/) || text.match(/name="_csrf" value="([0-9a-f]+)"/);
    if (m) this.tokens[this.scope(p)] = m[1];
  }

  async get(p) {
    const r = await this.raw(p);
    const text = await r.text();
    this.grab(p, text);
    return { status: r.status, text, headers: r.headers, location: r.headers.get('location') };
  }

  async post(p, form = {}, { csrf = true } = {}) {
    const body = new URLSearchParams();
    if (csrf) {
      if (!this.tokens[this.scope(p)]) await this.get(this.scope(p) === 'nb' ? '/netbanking/login' : '/');
      body.append('_csrf', this.tokens[this.scope(p)]);
    }
    for (const [k, v] of Object.entries(form)) if (v != null) body.append(k, String(v));
    const r = await this.raw(p, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: body.toString() });
    const text = await r.text();
    this.grab(p, text);
    return { status: r.status, text, headers: r.headers, location: r.headers.get('location') };
  }

  /** Full sign-in: password, then a fresh authenticator code. Leaves a fresh CSRF token. */
  async login(cid, password = PW[cid]) {
    this.ctx.unlock(cid);
    this.cid = cid;
    this.tokens = {};
    await this.get('/netbanking/login');
    const r = await this.post('/netbanking/login', { customerId: cid, password });
    if (r.location !== '/netbanking/login/verify') throw new Error(`password step failed for ${cid}: ${r.status} ${r.location}`);
    await this.get('/netbanking/login/verify');
    const r2 = await this.post('/netbanking/login/verify', { code: this.ctx.otp(cid) });
    if (r2.location !== '/netbanking/dashboard') throw new Error(`code step failed for ${cid}: ${r2.status}`);
    await this.get('/netbanking/dashboard');
    return this;
  }

  /** details -> review -> authorise with a fresh code. Returns the final response. */
  async pay(form, { code } = {}) {
    const r = await this.post('/netbanking/pay', form);
    if (r.status !== 303) return { step: 'details', ...r };
    const token = r.location.split('/').pop();
    const auth = await this.post(`/netbanking/authorise/${token}`, { code: code || this.ctx.otp(this.cid) });
    return { step: 'authorise', token, ...auth };
  }
}

module.exports = { setupBank, PW, SECRET, C, Jar };
