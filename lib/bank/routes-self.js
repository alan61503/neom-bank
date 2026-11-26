'use strict';
/*
 * Net banking: service requests (cheque book, stop cheque, contact details with
 * OTP), profile, password, authenticator re-link, active sessions with revoke,
 * login history, alert preferences, notifications.
 */
const QRCode = require('qrcode');
const totp = require('../totp');
const u = require('./util');
const ops = require('./ops');
const A = require('./auth');

const REQ_LABEL = { CHEQUE_BOOK: 'Cheque book', STOP_CHEQUE: 'Stop cheque', CONTACT_UPDATE: 'Contact details', CARD_REPLACEMENT: 'Card replacement' };
const REQ_ICON = { CHEQUE_BOOK: 'chequebook', STOP_CHEQUE: 'hand', CONTACT_UPDATE: 'user', CARD_REPLACEMENT: 'card' };

module.exports = function selfRoutes(app, nb) {
  const { d, sec } = nb;
  const need = nb.requireCustomer;
  const cidOf = nb.cid;
  const now = () => new Date().toISOString();

  function addRequest(cid, type, accountId, summary, status) {
    const ref = u.ref('SR', 9);
    d().prepare('INSERT INTO nb_requests (ref, customer_id, type, account_id, summary, status, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?)')
      .run(ref, cid, type, accountId, summary, status, now(), now());
    return ref;
  }

  // ---------------------------------------------------------------- service requests
  app.get('/netbanking/services', need, (req, res) => {
    const rows = d().prepare('SELECT * FROM nb_requests WHERE customer_id = ? ORDER BY id DESC').all(cidOf(req));
    nb.render(req, res, 'services', { title: 'Service requests', rows, REQ_LABEL, REQ_ICON });
  });

  const formPage = (req, res, kind, form = {}, errors = {}, error = null, status = 200) => {
    const c = A.getCustomer(d(), cidOf(req));
    nb.render(req, res, 'service-form', { title: { cheque: 'Request cheque book', stop: 'Stop a cheque', contact: 'Update contact details' }[kind],
      kind, accts: nb.accountsOf(c.id), form, errors, error,
      contact: { mobile: u.maskMobile(u.open(c.mobile_enc)), email: u.maskEmail(u.open(c.email_enc)), address: u.maskAddress(u.open(c.address_enc)) } }, status);
  };
  app.get('/netbanking/services/cheque-book', need, (req, res) => formPage(req, res, 'cheque', { leaves: '25' }));
  app.post('/netbanking/services/cheque-book', need, (req, res) => {
    const cid = cidOf(req);
    const form = { accountId: req.body.accountId, leaves: req.body.leaves };
    const acct = nb.own(req, 'nb_accounts', req.body.accountId, "AND type != 'GL'");
    if (!acct) return nb.notFound(req, res, 'account');
    if (!['25', '50', '100'].includes(String(req.body.leaves))) return formPage(req, res, 'cheque', form, { leaves: 'Choose 25, 50 or 100 leaves' }, 'Please correct the highlighted field.', 400);
    const open = d().prepare("SELECT ref FROM nb_requests WHERE customer_id = ? AND type = 'CHEQUE_BOOK' AND account_id = ? AND status IN ('Submitted','In progress','Dispatched')").get(cid, acct.id);
    if (open) return formPage(req, res, 'cheque', form, {}, `A cheque book request (${open.ref}) for this account is already in progress.`, 409);
    const ref = addRequest(cid, 'CHEQUE_BOOK', acct.id, `Cheque book, ${req.body.leaves} leaves, for ${u.maskAccount(acct.number)}`, 'Submitted');
    ops.notify(d(), cid, 'SERVICE', 'Cheque book requested', `${ref}: ${req.body.leaves} leaves for ${u.maskAccount(acct.number)}. Delivered to your registered address in 5–7 working days.`);
    nb.audit(req, 'nb.service.cheque_book', `${ref} ${u.maskAccount(acct.number)} leaves=${req.body.leaves}`);
    nb.flash(req, 'ok', `Request ${ref} submitted. Delivery in 5–7 working days.`);
    return res.redirect(303, '/netbanking/services');
  });

  app.get('/netbanking/services/stop-cheque', need, (req, res) => formPage(req, res, 'stop', {}));
  app.post('/netbanking/services/stop-cheque', need, (req, res) => {
    const cid = cidOf(req);
    const b = req.body;
    const form = { accountId: b.accountId, from: b.from, to: b.to, reason: b.reason };
    const acct = nb.own(req, 'nb_accounts', b.accountId, "AND type != 'GL'");
    if (!acct) return nb.notFound(req, res, 'account');
    const errors = {};
    if (!/^\d{6}$/.test(String(b.from || ''))) errors.from = 'Cheque numbers are 6 digits';
    const to = String(b.to || '').trim() || String(b.from || '');
    if (!/^\d{6}$/.test(to)) errors.to = 'Cheque numbers are 6 digits';
    else if (!errors.from && (Number(to) < Number(b.from) || Number(to) - Number(b.from) > 49)) errors.to = 'Range of up to 50 cheques';
    const reasons = ['Lost', 'Damaged', 'Payment not required', 'Incorrect details'];
    if (!reasons.includes(b.reason)) errors.reason = 'Choose a reason';
    if (Object.keys(errors).length) return formPage(req, res, 'stop', form, errors, 'Please correct the highlighted fields.', 400);
    const count = Number(to) - Number(b.from) + 1;
    const ref = addRequest(cid, 'STOP_CHEQUE', acct.id, `Stop payment: cheque${count > 1 ? 's' : ''} ${b.from}${count > 1 ? `–${to}` : ''} on ${u.maskAccount(acct.number)} (${b.reason})`, 'Completed');
    ops.notify(d(), cid, 'SERVICE', 'Stop payment recorded', `${ref}: ${count} cheque${count > 1 ? 's' : ''} from ${b.from} will not be paid.`);
    nb.audit(req, 'nb.service.stop_cheque', `${ref} ${u.maskAccount(acct.number)} count=${count}`);
    nb.flash(req, 'ok', `Stop payment recorded (${ref}). Cheque${count > 1 ? 's' : ''} ${b.from}${count > 1 ? `–${to}` : ''} will not be paid.`);
    return res.redirect(303, '/netbanking/services');
  });

  app.get('/netbanking/services/contact', need, (req, res) => formPage(req, res, 'contact', {}));
  app.post('/netbanking/services/contact', need, (req, res) => {
    const b = req.body;
    const form = { mobile: b.mobile, email: b.email };
    const errors = {};
    const mobile = String(b.mobile || '').replace(/[\s-]/g, '').replace(/^\+?91/, '');
    const email = String(b.email || '').trim().toLowerCase();
    if (!mobile && !email) return formPage(req, res, 'contact', form, {}, 'Enter a new mobile number, a new email, or both.', 400);
    if (mobile && !/^[6-9]\d{9}$/.test(mobile)) errors.mobile = '10-digit Indian mobile number';
    if (email && (!/^[^\s@<>]{1,64}@[A-Za-z0-9.-]{2,190}\.[A-Za-z]{2,}$/.test(email) || email.length > 254)) errors.email = 'Enter a valid email address';
    if (Object.keys(errors).length) return formPage(req, res, 'contact', form, errors, 'Please correct the highlighted fields.', 400);
    const token = nb.pendingPut(req, { kind: 'CONTACT', mobile: mobile || null, email: email || null, back: '/netbanking/services/contact' });
    return res.redirect(303, `/netbanking/authorise/${token}`);
  });
  /** Called by /netbanking/authorise/:token after the one-time code checks out. */
  nb.completeContact = (req, res, token, pend) => {
    const cid = cidOf(req);
    nb.pendingDel(req, token);
    const sets = []; const args = []; const what = [];
    if (pend.mobile) { sets.push('mobile_enc = ?'); args.push(u.seal(pend.mobile)); what.push('mobile'); }
    if (pend.email) { sets.push('email_enc = ?'); args.push(u.seal(pend.email)); what.push('email'); }
    d().prepare(`UPDATE nb_customers SET ${sets.join(', ')} WHERE id = ?`).run(...args, cid);
    const ref = addRequest(cid, 'CONTACT_UPDATE', null, `Updated ${what.join(' and ')}`, 'Completed');
    ops.notify(d(), cid, 'SECURITY', 'Contact details changed', `Your ${what.join(' and ')} ${what.length > 1 ? 'were' : 'was'} updated (${ref}). Not you? Call ${u.BANK.care}.`);
    nb.audit(req, 'nb.profile.contact_updated', `${ref} fields=${what.join(',')} (values not logged)`);
    nb.flash(req, 'ok', `Contact details updated (${ref}).`);
    return res.redirect(303, '/netbanking/profile');
  };

  // ---------------------------------------------------------------- profile
  app.get('/netbanking/profile', need, (req, res) => {
    const c = A.getCustomer(d(), cidOf(req));
    const prefs = JSON.parse(c.alert_prefs || '{}');
    nb.render(req, res, 'profile', { title: 'Profile', c, prefs,
      pii: { mobile: u.maskMobile(u.open(c.mobile_enc)), email: u.maskEmail(u.open(c.email_enc)), pan: u.maskPan(u.open(c.pan_enc)), address: u.maskAddress(u.open(c.address_enc)) },
      branch: require('./content').BRANCH_LIST.find((b) => b.ifsc === c.home_branch) });
  });
  app.post('/netbanking/profile/alerts', need, (req, res) => {
    const b = req.body;
    let above;
    try { above = u.parseAmount(b.txnAbove, 'Alert threshold', { min: 0, max: 100000000 }); } catch (e) { nb.flash(req, 'err', e.message); return res.redirect(303, '/netbanking/profile'); }
    const prefs = { txnAbove: above, login: sec.v.bool(b.login), beneficiary: sec.v.bool(b.beneficiary), card: sec.v.bool(b.card) };
    d().prepare('UPDATE nb_customers SET alert_prefs = ? WHERE id = ?').run(JSON.stringify(prefs), cidOf(req));
    nb.audit(req, 'nb.profile.alerts', `login=${prefs.login} payee=${prefs.beneficiary} card=${prefs.card} above=${above / 100}`);
    nb.flash(req, 'ok', 'Alert preferences saved.');
    res.redirect(303, '/netbanking/profile');
  });

  // ---------------------------------------------------------------- password
  app.get('/netbanking/profile/password', need, (req, res) => nb.render(req, res, 'password', { title: 'Change password', POLICY: A.POLICY, errors: {}, error: null }));
  app.post('/netbanking/profile/password', need, (req, res) => {
    const cid = cidOf(req);
    const page = (status, error, errors) => nb.render(req, res, 'password', { title: 'Change password', POLICY: A.POLICY, errors, error }, status);
    if (String(req.body.next || '') !== String(req.body.confirm || '')) return page(400, 'New passwords do not match.', { confirm: 'Does not match' });
    try {
      A.changePassword(d(), cid, String(req.body.current || ''), String(req.body.next || ''));
    } catch (e) {
      nb.audit(req, 'nb.password.change_failed', e.field === 'current' ? 'wrong current password' : 'policy or reuse');
      if (e.field === 'current') {
        const f = A.recordFailure(d(), cid);
        if (f.locked) return nb.endSession(req, res, 'locked', 'Too many incorrect passwords. Net banking is locked for your security.');
      }
      return page(400, e.message, { [e.field || 'next']: e.message });
    }
    // Sign out every other session of this customer.
    const s = req.session.nb;
    d().prepare("UPDATE nb_sessions SET ended_at = ?, end_reason = 'password_changed' WHERE customer_id = ? AND id != ? AND ended_at IS NULL").run(now(), cid, s.sid);
    ops.notify(d(), cid, 'SECURITY', 'Password changed', `Your net banking password was changed. Other devices were signed out. Not you? Call ${u.BANK.care}.`);
    nb.audit(req, 'nb.password.changed', 'password changed; other sessions ended');
    nb.flash(req, 'ok', 'Password changed. Other devices have been signed out.');
    return res.redirect(303, '/netbanking/security');
  });

  // ---------------------------------------------------------------- authenticator re-link
  app.get('/netbanking/profile/authenticator', need, (req, res) => nb.render(req, res, 'authenticator', { title: 'Authenticator', stage: 'verify', error: null }));
  app.post('/netbanking/profile/authenticator', need, nb.handle(async (req, res) => {
    const cid = cidOf(req);
    const c = A.getCustomer(d(), cid);
    if (req.body.stage === 'confirm') {
      const secret = u.open(c.totp_pending_enc);
      if (!secret || !req.session.nbRelink) return res.redirect(303, '/netbanking/profile/authenticator');
      const step = totp.verify(secret, req.body.code, 0);
      if (!step) {
        const qr = await QRCode.toDataURL(totp.otpauthUri(secret, cid, 'Neom Bank'), { margin: 1, width: 200, color: { dark: '#0B2545', light: '#FFFFFF' } });
        return nb.render(req, res, 'authenticator', { title: 'Authenticator', stage: 'scan', qr, secret: secret.match(/.{1,4}/g).join(' '), error: 'That code does not match the new key. Scan the QR again and enter the current code.' }, 401);
      }
      d().prepare('UPDATE nb_customers SET totp_secret_enc = totp_pending_enc, totp_pending_enc = NULL, totp_enabled = 1, totp_last_step = ? WHERE id = ?').run(step, cid);
      delete req.session.nbRelink;
      ops.notify(d(), cid, 'SECURITY', 'Authenticator changed', `A new authenticator app was linked. The old one no longer works. Not you? Call ${u.BANK.care}.`);
      nb.audit(req, 'nb.mfa.relinked', 'authenticator re-linked (old secret revoked)');
      nb.flash(req, 'ok', 'New authenticator linked. Codes from the old app no longer work.');
      return res.redirect(303, '/netbanking/security');
    }
    // stage 1: prove possession of password and the current authenticator
    const okPw = A.checkPassword(c, String(req.body.password || ''));
    const okCode = okPw && A.verifyOtp(d(), cid, req.body.code);
    if (!okPw || !okCode) {
      nb.audit(req, 'nb.mfa.relink_failed', okPw ? 'wrong code' : 'wrong password');
      const f = A.recordFailure(d(), cid);
      if (f.locked) return nb.endSession(req, res, 'locked', 'Too many incorrect attempts. Net banking is locked for your security.');
      return nb.render(req, res, 'authenticator', { title: 'Authenticator', stage: 'verify', error: 'Password or code is incorrect.' }, 401);
    }
    const secret = totp.generateSecret();
    d().prepare('UPDATE nb_customers SET totp_pending_enc = ? WHERE id = ?').run(u.seal(secret), cid);
    req.session.nbRelink = Date.now();
    const qr = await QRCode.toDataURL(totp.otpauthUri(secret, cid, 'Neom Bank'), { margin: 1, width: 200, color: { dark: '#0B2545', light: '#FFFFFF' } });
    return nb.render(req, res, 'authenticator', { title: 'Authenticator', stage: 'scan', qr, secret: secret.match(/.{1,4}/g).join(' '), error: null });
  }, '/netbanking/profile/authenticator'));

  // ---------------------------------------------------------------- security: sessions + login history
  app.get('/netbanking/security', need, (req, res) => {
    const cid = cidOf(req);
    const sessions = d().prepare('SELECT * FROM nb_sessions WHERE customer_id = ? AND ended_at IS NULL ORDER BY last_seen DESC').all(cid);
    const logins = d().prepare('SELECT * FROM nb_login_events WHERE customer_id = ? ORDER BY id DESC LIMIT 15').all(cid);
    const c = A.getCustomer(d(), cid);
    nb.render(req, res, 'security', { title: 'Security', sessions, logins, current: req.session.nb.sid, c });
  });
  app.post('/netbanking/security/sessions/:sid/revoke', need, (req, res) => {
    const cid = cidOf(req);
    const row = d().prepare('SELECT * FROM nb_sessions WHERE id = ? AND customer_id = ? AND ended_at IS NULL').get(String(req.params.sid), cid);
    if (!row) return nb.notFound(req, res, 'session');
    d().prepare("UPDATE nb_sessions SET ended_at = ?, end_reason = 'revoked' WHERE id = ?").run(now(), row.id);
    nb.audit(req, 'nb.session.revoke', `revoked session started ${row.created_at} (${row.device})`);
    if (row.id === req.session.nb.sid) return nb.endSession(req, res, 'logout', 'You signed out this session.');
    nb.flash(req, 'ok', `Signed out ${row.device}.`);
    return res.redirect(303, '/netbanking/security');
  });
  app.post('/netbanking/security/sessions/revoke-others', need, (req, res) => {
    const info = d().prepare("UPDATE nb_sessions SET ended_at = ?, end_reason = 'revoked' WHERE customer_id = ? AND id != ? AND ended_at IS NULL").run(now(), cidOf(req), req.session.nb.sid);
    nb.audit(req, 'nb.session.revoke_others', `${info.changes} other session(s) ended`);
    nb.flash(req, 'ok', `${info.changes} other session${info.changes === 1 ? '' : 's'} signed out.`);
    res.redirect(303, '/netbanking/security');
  });

  // ---------------------------------------------------------------- notifications
  app.get('/netbanking/notifications', need, (req, res) => {
    const rows = d().prepare('SELECT * FROM nb_notifications WHERE customer_id = ? ORDER BY id DESC LIMIT 60').all(cidOf(req));
    nb.render(req, res, 'notifications', { title: 'Notifications', rows });
  });
  app.post('/netbanking/notifications/read', need, (req, res) => {
    d().prepare('UPDATE nb_notifications SET read_at = ? WHERE customer_id = ? AND read_at IS NULL').run(now(), cidOf(req));
    res.redirect(303, '/netbanking/notifications');
  });
};
