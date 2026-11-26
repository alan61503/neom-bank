'use strict';
/*
 * Customer authentication: password check with progressive lockout (stored in
 * the database), an equal-cost path for unknown Customer IDs (no enumeration),
 * TOTP verification with replay protection, and the password policy.
 */
const cr = require('../crypto');
const totp = require('../totp');
const u = require('./util');

const MAX_FAILS = 5;
const LOCK_MINUTES = [5, 15, 60, 240]; // progressive: each lock lasts longer
const PW_HISTORY = 5;
const DUMMY_HASH = cr.hashPassword('not-a-real-password-used-for-timing');

const now = () => new Date().toISOString();

/** Short device description from the User-Agent (no raw UA stored). */
function device(req) {
  const ua = String(req.get('user-agent') || '');
  const b = /Edg\//.test(ua) ? 'Edge' : /OPR\//.test(ua) ? 'Opera' : /Firefox\//.test(ua) ? 'Firefox' : /Chrome\//.test(ua) ? 'Chrome'
    : /Safari\//.test(ua) ? 'Safari' : /node|undici|curl/i.test(ua) ? 'Script client' : 'Browser';
  const os = /Android/.test(ua) ? 'Android' : /iPhone|iPad/.test(ua) ? 'iOS' : /Windows/.test(ua) ? 'Windows' : /Mac OS X/.test(ua) ? 'macOS'
    : /Linux/.test(ua) ? 'Linux' : '';
  return os ? `${b} on ${os}` : b;
}

function getCustomer(d, id) { return d.prepare('SELECT * FROM nb_customers WHERE id = ?').get(String(id)); }

/** Lock state for a Customer ID (real customer row, or the guard row for unknown IDs). */
function lockState(d, loginId) {
  const c = getCustomer(d, loginId);
  const row = c || d.prepare('SELECT * FROM nb_login_guard WHERE login_key = ?').get(loginId) || { failed_attempts: 0, lock_level: 0, locked_until: null };
  const locked = !!(row.locked_until && Date.parse(row.locked_until) > Date.now());
  return { customer: c || null, row, locked, until: row.locked_until };
}

/** Count a failed password or code. Returns { locked, until, left, minutes }. */
function recordFailure(d, loginId) {
  const { customer, row } = lockState(d, loginId);
  let fails = row.failed_attempts + 1;
  let level = row.lock_level;
  let until = null;
  if (fails >= MAX_FAILS) {
    level += 1;
    const mins = LOCK_MINUTES[Math.min(level, LOCK_MINUTES.length) - 1];
    until = new Date(Date.now() + mins * 60000).toISOString();
    fails = 0;
  }
  if (customer) {
    d.prepare('UPDATE nb_customers SET failed_attempts = ?, lock_level = ?, locked_until = COALESCE(?, locked_until) WHERE id = ?').run(fails, level, until, customer.id);
  } else {
    d.prepare(`INSERT INTO nb_login_guard (login_key, failed_attempts, lock_level, locked_until, updated_at) VALUES (?,?,?,?,?)
      ON CONFLICT(login_key) DO UPDATE SET failed_attempts = excluded.failed_attempts, lock_level = excluded.lock_level,
      locked_until = COALESCE(excluded.locked_until, nb_login_guard.locked_until), updated_at = excluded.updated_at`).run(loginId, fails, level, until, now());
  }
  return { locked: !!until, until, left: until ? 0 : MAX_FAILS - fails, minutes: until ? LOCK_MINUTES[Math.min(level, LOCK_MINUTES.length) - 1] : 0, customer };
}

function clearFailures(d, id) {
  d.prepare('UPDATE nb_customers SET failed_attempts = 0, lock_level = 0, locked_until = NULL WHERE id = ?').run(id);
}

/** Password check that costs the same for unknown IDs. */
function checkPassword(customer, password) {
  if (!customer) { cr.verifyPassword(password, DUMMY_HASH); return false; }
  return cr.verifyPassword(password, customer.password_hash);
}

function secretOf(c) { return c && c.totp_enabled ? u.open(c.totp_secret_enc) : ''; }

/**
 * Verify an authenticator code with replay protection: the matched time step
 * must be newer than the last accepted one, and is recorded atomically.
 */
function verifyOtp(d, customerId, code, secret = null) {
  const c = getCustomer(d, customerId);
  const s = secret || secretOf(c);
  if (!c || !s) return false;
  const step = totp.verify(s, code, c.totp_last_step);
  if (!step) return false;
  const info = d.prepare('UPDATE nb_customers SET totp_last_step = ? WHERE id = ? AND totp_last_step < ?').run(step, customerId, step);
  return info.changes === 1;
}

/** Returns an array of unmet rules (empty = acceptable). */
function policyFailures(pw, customerId) {
  const s = String(pw || '');
  const out = [];
  if (s.length < 10) out.push('At least 10 characters');
  if (s.length > 64) out.push('At most 64 characters');
  if (!/[A-Z]/.test(s)) out.push('An upper-case letter');
  if (!/[a-z]/.test(s)) out.push('A lower-case letter');
  if (!/\d/.test(s)) out.push('A number');
  if (!/[^A-Za-z0-9]/.test(s)) out.push('A symbol');
  if (customerId && s.includes(customerId)) out.push('Must not contain your Customer ID');
  return out;
}
const POLICY = ['At least 10 characters', 'An upper-case letter', 'A lower-case letter', 'A number', 'A symbol', `Not one of your last ${PW_HISTORY} passwords`];

/** Change password; throws Error with a customer-facing message. */
function changePassword(d, customerId, current, next) {
  const c = getCustomer(d, customerId);
  if (!cr.verifyPassword(current, c.password_hash)) { const e = new Error('Your current password is incorrect.'); e.field = 'current'; throw e; }
  const fails = policyFailures(next, customerId);
  if (fails.length) { const e = new Error(`New password needs: ${fails.join(', ').toLowerCase()}.`); e.field = 'next'; throw e; }
  const history = JSON.parse(c.pw_history || '[]');
  if ([c.password_hash, ...history].some((h) => cr.verifyPassword(next, h))) {
    const e = new Error(`Choose a password you have not used in your last ${PW_HISTORY} changes.`); e.field = 'next'; throw e;
  }
  const newHistory = [c.password_hash, ...history].slice(0, PW_HISTORY - 1);
  d.prepare('UPDATE nb_customers SET password_hash = ?, pw_history = ?, pw_changed_at = ? WHERE id = ?')
    .run(cr.hashPassword(next), JSON.stringify(newHistory), now(), customerId);
}

module.exports = {
  MAX_FAILS, LOCK_MINUTES, PW_HISTORY, POLICY,
  device, getCustomer, lockState, recordFailure, clearFailures, checkPassword, secretOf, verifyOtp, policyFailures, changePassword,
};
