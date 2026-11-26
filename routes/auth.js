'use strict';
/*
 * Staff authentication: scrypt passwords, per-IP rate limiting, per-account lockout,
 * session regeneration (anti-fixation), TOTP MFA (RFC 6238) for the admin and
 * DPO roles with QR enrolment and replay protection.
 */
const QRCode = require('qrcode');
const cr = require('../lib/crypto');
const totp = require('../lib/totp');

const MAX_MFA_FAILURES = 5;

module.exports = function authRoutes(app, ctx) {
  const { db, sec } = ctx;
  const ipLimiter = sec.rateLimiter({ windowMs: 5 * 60 * 1000, max: Number(process.env.KAVERI_LOGIN_RATE || 20) });
  app.locals.loginLimiter = ipLimiter; // exposed for tests / demo reset

  const renderLogin = (res, status, error, extra = {}) => res.status(status).render('login', { title: 'Staff sign-in', error, demoUsers: [], ...extra }); // credentials are never listed on the page

  app.get('/login', (req, res) => {
    if (req.session.user) return res.redirect('/staff');
    renderLogin(res, 200, null);
  });

  function completeLogin(req, res, row, how) {
    const keepTour = req.session.tour;
    req.session.regenerate((err) => {
      if (err) return res.status(500).send('Session error');
      req.session.user = { id: row.id, username: row.username, role: row.role, display_name: row.display_name };
      req.session.lastSeen = Date.now();
      if (keepTour != null) req.session.tour = keepTour;
      db.get().prepare('UPDATE users SET failed_attempts = 0, locked_until = NULL, last_login = ? WHERE id = ?').run(db.now(), row.id);
      db.audit(row.username, 'auth.login', `role=${row.role}${how}; session id regenerated`, row.role);
      req.session.flash = { type: 'ok', msg: `Signed in as ${row.display_name}${how}.` };
      res.redirect('/staff');
    });
  }

  app.post('/login', (req, res) => {
    const ip = req.ip || 'unknown';
    const rl = ipLimiter.hit(ip);
    if (!rl.allowed) {
      db.audit('anonymous', 'auth.rate_limited', `IP ${ip} exceeded login rate; retry in ${rl.retryAfter}s`);
      res.set('Retry-After', String(rl.retryAfter));
      return renderLogin(res, 429, `Too many sign-in attempts from this address. Try again in ${rl.retryAfter} s.`);
    }
    let username;
    let password;
    try {
      username = sec.v.str(req.body.username, 'Username', { max: 64, pattern: /^[A-Za-z0-9._-]+$/ });
      password = sec.v.str(req.body.password, 'Password', { max: 200 });
    } catch (e) {
      return renderLogin(res, 400, e.message);
    }
    const u = db.getUser(username);
    if (u && u.locked_until && Date.parse(u.locked_until) > Date.now()) {
      db.audit(username, 'auth.locked_attempt', `login refused: locked until ${u.locked_until}`);
      return renderLogin(res, 423, `Account locked after ${sec.LOCKOUT.maxFailures} failed attempts. Try again after ${new Date(u.locked_until).toLocaleTimeString('en-IN')} or ask an admin to unlock it.`);
    }
    if (!u || !cr.verifyPassword(password, u.password_hash)) {
      if (u) {
        const fails = u.failed_attempts + 1;
        if (fails >= sec.LOCKOUT.maxFailures) {
          const until = new Date(Date.now() + sec.LOCKOUT.lockMinutes * 60000).toISOString();
          db.get().prepare('UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?').run(fails, until, u.id);
          db.audit(username, 'auth.lockout', `${fails} consecutive failures: locked for ${sec.LOCKOUT.lockMinutes} min`);
          return renderLogin(res, 423, `Account locked for ${sec.LOCKOUT.lockMinutes} minutes after ${fails} failed attempts.`);
        }
        db.get().prepare('UPDATE users SET failed_attempts = ? WHERE id = ?').run(fails, u.id);
      }
      db.audit(username, 'auth.login_failed', u ? `wrong password (${u.failed_attempts + 1}/${sec.LOCKOUT.maxFailures})` : 'unknown user');
      return renderLogin(res, 401, 'Invalid credentials.');
    }
    if (sec.requiresMfa(u.role)) {
      // Password correct, but NOT signed in until the second factor passes.
      return req.session.regenerate((err) => {
        if (err) return res.status(500).send('Session error');
        req.session.pendingMfa = { id: u.id, fails: 0 };
        db.audit(u.username, 'auth.password_ok', 'second factor required', u.role);
        res.redirect(u.mfa_enabled ? '/staff/mfa' : '/staff/mfa/setup');
      });
    }
    return completeLogin(req, res, u, '');
  });

  function pendingUser(req) {
    const p = req.session.pendingMfa;
    return p ? db.getUserById(p.id) : null;
  }

  function mfaFailure(req, res, row, view, locals) {
    const p = req.session.pendingMfa;
    p.fails += 1;
    db.audit(row.username, 'auth.mfa_failed', `wrong or replayed code (${p.fails}/${MAX_MFA_FAILURES})`, row.role);
    if (p.fails >= MAX_MFA_FAILURES) {
      delete req.session.pendingMfa;
      return renderLogin(res, 401, 'Too many wrong codes. Please sign in again.');
    }
    return res.status(401).render(view, { ...locals, error: 'That code is not valid (or was already used). Enter the current 6-digit code.' });
  }

  async function setupLocals(row) {
    let secret = row.mfa_pending_secret;
    if (!secret) {
      secret = totp.generateSecret();
      // stored server-side so `npm run totp -- <user>` can help a presenter without a phone
      db.get().prepare('UPDATE users SET mfa_pending_secret = ? WHERE id = ?').run(secret, row.id);
    }
    const qr = await QRCode.toDataURL(totp.otpauthUri(secret, row.username), { margin: 1, width: 220 });
    return { title: 'Set up two-factor authentication', username: row.username, qr, secret: secret.match(/.{1,4}/g).join(' '), rawSecret: secret };
  }

  app.get('/mfa/setup', ctx.handle(async (req, res) => {
    const row = pendingUser(req);
    if (!row) return res.redirect('/staff/login');
    if (row.mfa_enabled) return res.redirect('/staff/mfa');
    const locals = await setupLocals(row);
    res.render('mfa_setup', { ...locals, error: null });
  }));

  app.post('/mfa/setup', ctx.handle(async (req, res) => {
    const row = pendingUser(req);
    if (!row) return res.redirect('/staff/login');
    if (row.mfa_enabled) return res.redirect('/staff/mfa');
    const locals = await setupLocals(row);
    const step = totp.verify(locals.rawSecret, req.body.code, 0);
    if (!step) return mfaFailure(req, res, row, 'mfa_setup', locals);
    db.get().prepare('UPDATE users SET mfa_secret = ?, mfa_enabled = 1, mfa_last_step = ?, mfa_pending_secret = NULL WHERE id = ?')
      .run(locals.rawSecret, step, row.id);
    db.audit(row.username, 'auth.mfa_enrolled', 'authenticator app enrolled (TOTP, RFC 6238)', row.role);
    return completeLogin(req, res, db.getUserById(row.id), ' with MFA (new enrolment)');
  }));

  app.get('/mfa', (req, res) => {
    const row = pendingUser(req);
    if (!row) return res.redirect('/staff/login');
    if (!row.mfa_enabled) return res.redirect('/staff/mfa/setup');
    res.render('mfa_verify', { title: 'Two-factor authentication', username: row.username, error: null });
  });

  app.post('/mfa', (req, res) => {
    const row = pendingUser(req);
    if (!row) return res.redirect('/staff/login');
    if (!row.mfa_enabled) return res.redirect('/staff/mfa/setup');
    const step = totp.verify(row.mfa_secret, req.body.code, row.mfa_last_step);
    if (!step) return mfaFailure(req, res, row, 'mfa_verify', { title: 'Two-factor authentication', username: row.username });
    db.get().prepare('UPDATE users SET mfa_last_step = ? WHERE id = ?').run(step, row.id);
    return completeLogin(req, res, row, ' with MFA');
  });

  app.post('/mfa/cancel', (req, res) => {
    delete req.session.pendingMfa;
    res.redirect('/staff/login');
  });

  app.post('/logout', (req, res) => {
    const u = req.session.user;
    req.session.regenerate(() => {
      if (u) db.audit(u.username, 'auth.logout', null, u.role);
      req.session.flash = { type: 'info', msg: 'Signed out.' };
      res.redirect('/staff/login');
    });
  });
};
