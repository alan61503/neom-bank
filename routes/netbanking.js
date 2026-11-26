'use strict';
/*
 * Customer net banking (/netbanking/*). Uses the nb.sid session set up in server.js
 * (cookie path /netbanking, separate from the staff session).
 *
 * This file holds the shared plumbing: no-store caching, the customer idle and
 * absolute timeouts, server-side session revocation, the sign-in guard, audit and
 * render helpers, and the bank's own 404 / error pages. Feature routes live in
 * lib/bank/routes-*.js.
 */
const view = require('../lib/bank/view');
const u = require('../lib/bank/util');
const { BankError } = require('../lib/bank/ledger');

const env = (k, dflt) => (process.env[k] != null && process.env[k] !== '' ? Number(process.env[k]) : dflt);

module.exports = function netbanking(app, ctx) {
  const { db, sec } = ctx;
  const IDLE_MS = env('NB_IDLE_MINUTES', 10) * 60000;
  const ABS_MS = env('NB_ABSOLUTE_MINUTES', 60) * 60000;
  const d = () => db.get();

  const nb = {
    d, db, sec, IDLE_MS, ABS_MS,
    cid: (req) => (req.session.customer ? req.session.customer.id : null),
    audit(req, action, detail) {
      const id = typeof req === 'string' ? req : nb.cid(req);
      return db.audit(id ? `cust:${id}` : 'anonymous', action, detail == null ? '' : String(detail), 'customer');
    },
    flash(req, type, msg) { req.session.flash = { type, msg }; },
    render(req, res, name, data = {}, status = 200) {
      const cid = nb.cid(req);
      let me = null;
      if (cid) {
        const c = d().prepare('SELECT id, name, prev_login_at, prev_login_ip FROM nb_customers WHERE id = ?').get(cid);
        const unread = d().prepare('SELECT COUNT(*) AS n FROM nb_notifications WHERE customer_id = ? AND read_at IS NULL').get(cid).n;
        me = { ...c, initials: view.initials(c.name), first: c.name.split(' ')[0], unread };
      }
      return res.status(status).render(`nb/${name}`, {
        ...view.helpers, me, here: req.path, flash: res.locals.flash || null, csrfToken: res.locals.csrfToken,
        idleSeconds: Math.round(IDLE_MS / 1000), title: '', ...data,
      });
    },
    /** 404 for anything not owned by the signed-in customer (and audit the attempt). */
    notFound(req, res, what) {
      if (what) nb.audit(req, 'nb.authz.not_found', `${what} ${req.method} ${req.path}`);
      return nb.render(req, res, 'error', { title: 'Not found', code: 404, heading: 'We couldn’t find that page',
        message: 'It may have moved, or the link may be incomplete.' }, 404);
    },
    requireCustomer(req, res, next) {
      if (req.session.customer) return next();
      nb.flash(req, 'info', 'Please log in to continue.');
      return res.redirect('/netbanking/login');
    },
    /** Wrap async handlers: BankError -> flash + redirect back; NOT_FOUND -> 404. */
    handle(fn, back) {
      return async (req, res, next) => {
        try { await fn(req, res, next); } catch (err) {
          if (err instanceof BankError && err.code === 'NOT_FOUND') return nb.notFound(req, res, 'object');
          if (err instanceof sec.ValidationError) {
            nb.flash(req, 'err', err.message);
            return res.redirect(typeof back === 'function' ? back(req) : back || '/netbanking/dashboard');
          }
          return next(err);
        }
      };
    },
    endSession(req, res, reason, message) {
      const s = req.session;
      const cid = nb.cid(req);
      if (s.nb && s.nb.sid) d().prepare('UPDATE nb_sessions SET ended_at = ?, end_reason = ? WHERE id = ? AND ended_at IS NULL').run(new Date().toISOString(), reason, s.nb.sid);
      if (cid) nb.audit(cid, `nb.session.${reason}`, 'session ended');
      return s.regenerate(() => {
        req.session.flash = { type: 'info', msg: message };
        if (sec.wantsJson(req)) return res.status(401).json({ ok: false, error: message });
        return res.redirect('/netbanking/login');
      });
    },
  };

  // ------------------------------------------------------------------ shared middleware for /netbanking
  app.use('/netbanking', (req, res, next) => {
    res.set('Cache-Control', 'no-store');
    res.set('Pragma', 'no-cache');
    const s = req.session;
    if (!s.customer) return next();
    const t = Date.now();
    if (s.nb.lastSeen && t - s.nb.lastSeen > IDLE_MS) {
      return nb.endSession(req, res, 'idle_timeout', `You were logged out after ${Math.round(IDLE_MS / 60000) || 1} minutes of inactivity.`);
    }
    if (t - s.nb.loginAt > ABS_MS) {
      return nb.endSession(req, res, 'absolute_timeout', 'Your session reached its maximum length. Please log in again.');
    }
    const row = d().prepare('SELECT ended_at FROM nb_sessions WHERE id = ?').get(s.nb.sid);
    if (!row || row.ended_at) return nb.endSession(req, res, 'revoked', 'This session was signed out from another device.');
    s.nb.lastSeen = t;
    if (!req.path.startsWith('/session/ping')) d().prepare('UPDATE nb_sessions SET last_seen = ? WHERE id = ?').run(new Date(t).toISOString(), s.nb.sid);
    return next();
  });

  app.get('/netbanking', (req, res) => res.redirect(req.session.customer ? '/netbanking/dashboard' : '/netbanking/login'));

  require('../lib/bank/routes-auth')(app, nb);
  require('../lib/bank/routes-money')(app, nb);
  require('../lib/bank/routes-self')(app, nb);

  // ------------------------------------------------------------------ bank-branded 404 and error pages
  app.use('/netbanking', (req, res) => nb.notFound(req, res, null));
  // eslint-disable-next-line no-unused-vars
  app.use('/netbanking', (err, req, res, next) => {
    console.error(err);
    const status = err.status || err.statusCode || 500;
    if (sec.wantsJson(req)) return res.status(status).json({ ok: false, error: status === 500 ? 'Internal error' : err.message });
    return nb.render(req, res, 'error', { title: 'Something went wrong', code: status,
      heading: status === 500 ? 'Something went wrong on our side' : 'Request could not be completed',
      message: status === 500 ? `No money has moved because of this error. Please try again, or call ${u.BANK.care}.` : err.message }, status);
  });
};
