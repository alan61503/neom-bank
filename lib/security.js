'use strict';
/*
 * security.js — the console's own protections: CSRF synchroniser tokens,
 * login rate limiting, input validation helpers and role-based access control.
 * Everything here uses Node built-ins only.
 */
const crypto = require('node:crypto');

// ---------------------------------------------------------------- RBAC
// Roles: security_admin (admin), privacy_officer (dpo), read_only (viewer).
// Anonymous visitors may browse read-only screens and run stateless analysers.
const ROLE_LABELS = {
  security_admin: 'Security Admin / CISO',
  privacy_officer: 'Privacy / Compliance Officer (DPO)',
  read_only: 'Read-only reviewer',
};

const PERMS = {
  'soc.run': ['security_admin'],
  'soc.respond': ['security_admin'],
  'risk.edit': ['security_admin'],
  'phish.run': ['security_admin'],
  'lab.sqli': ['security_admin'],
  'audit.view': ['security_admin', 'privacy_officer', 'read_only'],
  'audit.tamper': ['security_admin'],
  'db.view': ['security_admin'],
  'users.manage': ['security_admin'],
  'demo.reset': ['security_admin'],
};

// Roles that can change the framework must pass a second factor.
const MFA_ROLES = ['security_admin', 'privacy_officer'];

function can(user, perm) {
  if (!user) return false;
  const list = PERMS[perm];
  return !!list && list.includes(user.role);
}
function requiresMfa(role) { return MFA_ROLES.includes(role); }

// ---------------------------------------------------------------- CSRF
function newToken() { return crypto.randomBytes(32).toString('hex'); }

function tokensEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  return crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
}

/**
 * Synchroniser-token CSRF protection. A random token lives in the session and
 * must come back on every state-changing request, either as the `_csrf` form
 * field or the `X-CSRF-Token` header (used by the small fetch() helpers).
 * @param {{exempt?: string[], onReject?: Function}} opts
 */
function csrf(opts = {}) {
  const exempt = new Set(opts.exempt || []);
  return function csrfMiddleware(req, res, next) {
    if (!req.session.csrfToken) req.session.csrfToken = newToken();
    res.locals.csrfToken = req.session.csrfToken;
    if (['GET', 'HEAD', 'OPTIONS'].includes(req.method) || exempt.has(req.path)) return next();
    const sent = (req.body && req.body._csrf) || req.get('x-csrf-token');
    if (tokensEqual(sent, req.session.csrfToken)) return next();
    if (opts.onReject) opts.onReject(req);
    res.status(403);
    if (wantsJson(req)) return res.json({ ok: false, error: 'CSRF token missing or invalid' });
    if (req.path === '/netbanking' || req.path.startsWith('/netbanking/')) {
      return res.render('nb/error', { ...require('./bank/view').helpers, me: null, flash: null, here: req.path, idleSeconds: 600,
        title: 'Request blocked', code: 403, heading: 'This request was blocked', message: 'The form expired. Reload the page and try again.' });
    }
    return res.render('error', { title: 'Request blocked (CSRF)',
      message: 'This form was missing its anti-forgery token, so the request was refused. Reload the page and try again.' });
  };
}

function wantsJson(req) {
  return /(^|\/)api\//.test((req.originalUrl || req.path).split('?')[0]) || (req.get('accept') || '').includes('application/json');
}

// ---------------------------------------------------------------- rate limiting
/**
 * Fixed-window in-memory limiter keyed by e.g. IP address.
 * @returns {{hit:(key:string)=>{allowed:boolean, remaining:number, retryAfter:number}, reset:Function}}
 */
function rateLimiter({ windowMs, max }) {
  const hits = new Map();
  return {
    hit(key, now = Date.now()) {
      let e = hits.get(key);
      if (!e || now - e.start >= windowMs) { e = { start: now, count: 0 }; hits.set(key, e); }
      e.count += 1;
      const allowed = e.count <= max;
      return { allowed, remaining: Math.max(0, max - e.count),
        retryAfter: allowed ? 0 : Math.ceil((e.start + windowMs - now) / 1000) };
    },
    reset() { hits.clear(); },
  };
}

// Account lockout policy
const LOCKOUT = { maxFailures: 5, lockMinutes: 5 };

// ---------------------------------------------------------------- validation
class ValidationError extends Error {
  constructor(message) { super(message); this.name = 'ValidationError'; this.status = 400; }
}

const v = {
  /** Trimmed string with length / pattern checks. */
  str(value, name, { min = 0, max = 200, pattern = null, required = true } = {}) {
    const s = value == null ? '' : String(value).trim();
    if (!s) {
      if (required) throw new ValidationError(`${name} is required.`);
      return '';
    }
    if (s.length < min) throw new ValidationError(`${name} must be at least ${min} characters.`);
    if (s.length > max) throw new ValidationError(`${name} must be at most ${max} characters.`);
    if (pattern && !pattern.test(s)) throw new ValidationError(`${name} has an invalid format.`);
    return s;
  },
  /** Multi-line text (keeps newlines). */
  text(value, name, { max = 20000, required = false } = {}) {
    const s = value == null ? '' : String(value).replace(/\r\n/g, '\n');
    if (!s.trim() && required) throw new ValidationError(`${name} is required.`);
    if (s.length > max) throw new ValidationError(`${name} is too long (max ${max} characters).`);
    return s;
  },
  int(value, name, { min = -Infinity, max = Infinity } = {}) {
    const s = String(value == null ? '' : value).trim();
    if (!/^-?\d+$/.test(s)) throw new ValidationError(`${name} must be a whole number.`);
    const n = Number(s);
    if (n < min || n > max) throw new ValidationError(`${name} must be between ${min} and ${max}.`);
    return n;
  },
  oneOf(value, name, list) {
    const s = String(value == null ? '' : value);
    if (!list.includes(s)) throw new ValidationError(`${name} is not an allowed value.`);
    return s;
  },
  ipv4(value, name) {
    const s = v.str(value, name, { max: 15 });
    const m = s.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (!m || m.slice(1).some((o) => Number(o) > 255)) throw new ValidationError(`${name} must be an IPv4 address.`);
    return s;
  },
  bool(value) { return value === true || value === 'true' || value === 'on' || value === '1' || value === 1; },
};

module.exports = {
  ROLE_LABELS, PERMS, MFA_ROLES, can, requiresMfa,
  csrf, newToken, tokensEqual, wantsJson,
  rateLimiter, LOCKOUT,
  ValidationError, v,
};
