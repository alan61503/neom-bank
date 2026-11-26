'use strict';
/*
 * Net banking sign-in: Customer ID + password, then a one-time code from an
 * authenticator app (QR enrolment on first sign-in). Per-IP rate limit,
 * progressive lockout in the database, generic errors, session regeneration at
 * each privilege change, server-side session records, secure logout.
 */
const crypto = require('node:crypto');
const QRCode = require('qrcode');
const totp = require('../totp');
const u = require('./util');
const A = require('./auth');
const ops = require('./ops');

const GENERIC = 'The Customer ID or password you entered is incorrect.';
const PENDING_MS = 5 * 60000;
const MAX_OTP_FAILS = 3;

module.exports = function authRoutes(app, nb) {
  const { d, sec } = nb;
  const limiter = sec.rateLimiter({ windowMs: 5 * 60000, max: Number(process.env.NB_LOGIN_RATE || 30) });
  app.locals.nbLoginLimiter = limiter;

  const lockedMsg = (until) => `For your security, net banking access for this Customer ID is locked until ${u.fmtTime(until)} IST after repeated unsuccessful attempts. Call ${u.BANK.care} if you need help.`;
  const loginPage = (req, res, status, error, form = {}) => nb.render(req, res, 'login', { title: 'Login', error, form }, status);

  app.get('/netbanking/login', (req, res) => {
    if (req.session.customer) return res.redirect('/netbanking/dashboard');
    return loginPage(req, res, 200, null);
  });

  app.post('/netbanking/login', (req, res) => {
    const ip = req.ip || 'unknown';
    const rl = limiter.hit(ip);
    if (!rl.allowed) {
      nb.audit('anonymous', 'nb.login.rate_limited', `ip=${ip} retry_after=${rl.retryAfter}s`);
      res.set('Retry-After', String(rl.retryAfter));
      return loginPage(req, res, 429, `Too many login attempts from this network. Please wait ${Math.ceil(rl.retryAfter / 60)} minute(s) and try again.`);
    }
    const loginId = String(req.body.customerId || '').replace(/\s+/g, '');
    const password = String(req.body.password || '');
    const form = { customerId: loginId.slice(0, 12) };
    if (!/^\d{8,10}$/.test(loginId)) return loginPage(req, res, 400, 'Enter your 8 to 10 digit Customer ID.', form);
    if (!password || password.length > 128) return loginPage(req, res, 400, 'Enter your password.', form);

    const ls = A.lockState(d(), loginId);
    if (ls.locked) {
      A.checkPassword(null, password); // same cost either way; the password is not evaluated while locked
      if (ls.customer) {
        d().prepare('INSERT INTO nb_login_events (customer_id, at, ip, device, outcome) VALUES (?,?,?,?,?)').run(loginId, new Date().toISOString(), ip, A.device(req), 'LOCKED');
        nb.audit(loginId, 'nb.login.locked', `attempt refused while locked until ${ls.until}`);
      } else nb.audit('anonymous', 'nb.login.locked', 'attempt on a locked unknown Customer ID');
      return loginPage(req, res, 423, lockedMsg(ls.until), form);
    }
    const c = ls.customer && ls.customer.status === 'ACTIVE' ? ls.customer : null;
    if (!A.checkPassword(c, password)) {
      const f = A.recordFailure(d(), loginId);
      if (c) {
        d().prepare('INSERT INTO nb_login_events (customer_id, at, ip, device, outcome) VALUES (?,?,?,?,?)').run(c.id, new Date().toISOString(), ip, A.device(req), 'WRONG_PASSWORD');
        nb.audit(c.id, f.locked ? 'nb.login.lockout' : 'nb.login.failed', f.locked ? `locked for ${f.minutes} min (progressive)` : `wrong password; ${f.left} attempt(s) left`);
        if (f.locked) ops.notify(d(), c.id, 'SECURITY', 'Net banking locked', `Locked for ${f.minutes} minutes after ${A.MAX_FAILS} unsuccessful attempts. Not you? Call ${u.BANK.care}.`);
      } else {
        nb.audit('anonymous', f.locked ? 'nb.login.lockout' : 'nb.login.failed', 'unknown Customer ID');
      }
      if (f.locked) return loginPage(req, res, 423, lockedMsg(f.until), form);
      return loginPage(req, res, 401, f.left <= 2 ? `${GENERIC} ${f.left} attempt${f.left === 1 ? '' : 's'} left before access is locked.` : GENERIC, form);
    }
    // Password correct: not signed in yet. New session id before the second factor.
    return req.session.regenerate((err) => {
      if (err) return res.status(500).send('Session error');
      req.session.nbPendingLogin = { cid: c.id, at: Date.now(), fails: 0 };
      nb.audit(c.id, 'nb.login.password_ok', 'second factor required');
      return res.redirect(c.totp_enabled ? '/netbanking/login/verify' : '/netbanking/login/enrol');
    });
  });

  function pending(req) {
    const p = req.session.nbPendingLogin;
    if (!p) return null;
    if (Date.now() - p.at > PENDING_MS) { delete req.session.nbPendingLogin; return null; }
    return A.getCustomer(d(), p.cid);
  }
  function expired(req, res) {
    nb.flash(req, 'info', 'Your login timed out. Please start again.');
    return res.redirect('/netbanking/login');
  }

  function completeLogin(req, res, c, how) {
    const ip = req.ip || 'unknown';
    const dev = A.device(req);
    return req.session.regenerate((err) => {
      if (err) return res.status(500).send('Session error');
      const sid = crypto.randomBytes(16).toString('hex');
      const t = new Date().toISOString();
      req.session.customer = { id: c.id, name: c.name };
      req.session.nb = { sid, loginAt: Date.now(), lastSeen: Date.now() };
      req.session.csrfToken = sec.newToken();
      const D = d();
      D.prepare('INSERT INTO nb_sessions (id, customer_id, created_at, last_seen, ip, device) VALUES (?,?,?,?,?,?)').run(sid, c.id, t, t, ip, dev);
      D.prepare(`UPDATE nb_customers SET prev_login_at = last_login_at, prev_login_ip = last_login_ip, last_login_at = ?, last_login_ip = ?,
        failed_attempts = 0, lock_level = 0, locked_until = NULL WHERE id = ?`).run(t, ip, c.id);
      D.prepare('INSERT INTO nb_login_events (customer_id, at, ip, device, outcome) VALUES (?,?,?,?,?)').run(c.id, t, ip, dev, 'SUCCESS');
      const prefs = JSON.parse(c.alert_prefs || '{}');
      if (prefs.login !== false) ops.notify(D, c.id, 'SECURITY', 'New login to net banking', `${dev} · ${ip}. Not you? Call ${u.BANK.care}.`, t);
      nb.audit(c.id, 'nb.login.success', `${how}; session id regenerated; device=${dev}`);
      return res.redirect('/netbanking/dashboard');
    });
  }

  function otpFailure(req, res, c, viewName, locals) {
    const p = req.session.nbPendingLogin;
    p.fails += 1;
    const f = A.recordFailure(d(), c.id); // wrong codes count towards the same lockout
    nb.audit(c.id, 'nb.login.otp_failed', `wrong or reused code (${p.fails}/${MAX_OTP_FAILS})`);
    if (f.locked || p.fails >= MAX_OTP_FAILS) {
      delete req.session.nbPendingLogin;
      if (f.locked) ops.notify(d(), c.id, 'SECURITY', 'Net banking locked', `Locked for ${f.minutes} minutes after repeated wrong codes.`);
      return loginPage(req, res, f.locked ? 423 : 401, f.locked ? lockedMsg(f.until) : 'Too many incorrect codes. Please log in again.');
    }
    return nb.render(req, res, viewName, { ...locals, error: 'That code is incorrect or has already been used. Enter the current 6-digit code.' }, 401);
  }

  // ---------------------------------------------------------------- first-time authenticator enrolment
  async function enrolLocals(c) {
    let secret = u.open(c.totp_pending_enc);
    if (!secret) {
      secret = totp.generateSecret();
      d().prepare('UPDATE nb_customers SET totp_pending_enc = ? WHERE id = ?').run(u.seal(secret), c.id);
    }
    const uri = totp.otpauthUri(secret, c.id, 'Neom Bank');
    const qr = await QRCode.toDataURL(uri, { margin: 1, width: 200, color: { dark: '#0B2545', light: '#FFFFFF' } });
    return { title: 'Link authenticator', qr, secret: secret.match(/.{1,4}/g).join(' '), raw: secret, name: c.name.split(' ')[0] };
  }

  app.get('/netbanking/login/enrol', nb.handle(async (req, res) => {
    const c = pending(req);
    if (!c) return expired(req, res);
    if (c.totp_enabled) return res.redirect('/netbanking/login/verify');
    const l = await enrolLocals(c);
    return nb.render(req, res, 'login-enrol', { ...l, raw: undefined, error: null });
  }, '/netbanking/login'));

  app.post('/netbanking/login/enrol', nb.handle(async (req, res) => {
    const c = pending(req);
    if (!c) return expired(req, res);
    if (c.totp_enabled) return res.redirect('/netbanking/login/verify');
    const l = await enrolLocals(c);
    const step = totp.verify(l.raw, req.body.code, c.totp_last_step);
    if (!step) return otpFailure(req, res, c, 'login-enrol', { ...l, raw: undefined });
    d().prepare('UPDATE nb_customers SET totp_secret_enc = totp_pending_enc, totp_pending_enc = NULL, totp_enabled = 1, totp_last_step = ? WHERE id = ?').run(step, c.id);
    nb.audit(c.id, 'nb.mfa.enrolled', 'authenticator linked (TOTP, RFC 6238)');
    ops.notify(d(), c.id, 'SECURITY', 'Authenticator linked', 'An authenticator app was linked to your net banking.');
    return completeLogin(req, res, A.getCustomer(d(), c.id), 'password + new authenticator');
  }, '/netbanking/login'));

  // ---------------------------------------------------------------- one-time code
  app.get('/netbanking/login/verify', (req, res) => {
    const c = pending(req);
    if (!c) return expired(req, res);
    if (!c.totp_enabled) return res.redirect('/netbanking/login/enrol');
    return nb.render(req, res, 'login-verify', { title: 'Verify', name: c.name.split(' ')[0], error: null });
  });

  app.post('/netbanking/login/verify', (req, res) => {
    const c = pending(req);
    if (!c) return expired(req, res);
    if (!c.totp_enabled) return res.redirect('/netbanking/login/enrol');
    if (A.lockState(d(), c.id).locked) { delete req.session.nbPendingLogin; return loginPage(req, res, 423, lockedMsg(A.lockState(d(), c.id).until)); }
    if (!A.verifyOtp(d(), c.id, req.body.code)) return otpFailure(req, res, c, 'login-verify', { title: 'Verify', name: c.name.split(' ')[0] });
    return completeLogin(req, res, c, 'password + authenticator code');
  });

  app.post('/netbanking/login/cancel', (req, res) => {
    delete req.session.nbPendingLogin;
    res.redirect('/netbanking/login');
  });

  // ---------------------------------------------------------------- logout
  app.post('/netbanking/logout', (req, res) => {
    const cid = nb.cid(req);
    const s = req.session;
    if (s.nb && s.nb.sid) d().prepare("UPDATE nb_sessions SET ended_at = ?, end_reason = 'logout' WHERE id = ? AND ended_at IS NULL").run(new Date().toISOString(), s.nb.sid);
    const name = s.customer ? s.customer.name.split(' ')[0] : null;
    return s.destroy(() => {
      if (cid) nb.audit(cid, 'nb.logout', 'session destroyed, cookie cleared');
      res.clearCookie('nb.sid', { path: '/netbanking' });
      req.session = null;
      return res.render('nb/logged-out', { ...require('./view').helpers, title: 'Logged out', name, me: null, flash: null, here: '' });
    });
  });

  app.post('/netbanking/session/ping', (req, res) => {
    if (!req.session.customer) return res.status(401).json({ ok: false });
    return res.json({ ok: true, idleSeconds: Math.round(nb.IDLE_MS / 1000) });
  });

  app.get('/netbanking/forgot', (req, res) => nb.render(req, res, 'forgot', { title: 'Forgot password' }));
};
