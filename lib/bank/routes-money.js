'use strict';
/*
 * Net banking: dashboard, accounts and statements (with CSV export), payments
 * (own / Neom / NEFT / IMPS / bills / credit card) through details -> review ->
 * one-time code -> receipt, payees with OTP activation and cooling period, cards
 * and card controls, fixed deposits. Every lookup is scoped to the signed-in
 * customer; anything else is a 404 that is written to the audit log.
 */
const u = require('./util');
const rates = require('./rates');
const ops = require('./ops');
const A = require('./auth');
const { BankError } = require('./ledger');

const DAY = 86400000;
const PAGE = 20;
const PENDING_TTL = 10 * 60000;

const BILLERS = {
  Electricity: { providers: ['Deccan Power Distribution Ltd', 'Western Grid Power Ltd', 'Coastal Electricity Supply Co.', 'Southern Power Distribution Ltd'], label: 'Consumer number', hint: '8 to 13 digits', re: /^\d{8,13}$/ },
  'Mobile postpaid': { providers: ['Airwave Mobile', 'Skyline Mobile'], label: 'Mobile number', hint: '10 digits', re: /^[6-9]\d{9}$/ },
  Broadband: { providers: ['CityLink Fibre', 'FibreNet Broadband'], label: 'Account ID', hint: '6 to 14 letters or digits', re: /^[A-Z0-9]{6,14}$/ },
  'Piped gas': { providers: ['Metro City Gas', 'Western Gas Network'], label: 'Customer number', hint: '6 to 12 letters or digits', re: /^[A-Z0-9]{6,12}$/ },
  'Credit card': { providers: ['Credit card – other bank'], label: 'Card number', hint: '16 digits; stored encrypted, shown masked', re: /^\d{16}$/ },
};
const BILL_ICON = { Electricity: 'zap', 'Mobile postpaid': 'mobile', Broadband: 'wifi', 'Piped gas': 'home', 'Credit card': 'card' };

module.exports = function moneyRoutes(app, nb) {
  const { d, sec } = nb;
  const need = nb.requireCustomer;
  const cidOf = nb.cid;

  const accountsOf = (cid) => d().prepare("SELECT * FROM nb_accounts WHERE customer_id = ? AND type != 'GL' ORDER BY type DESC, id").all(cid);
  const label = (a) => `${a.product} · ${u.maskAccount(a.number)}`;
  const own = (req, table, id, extra = '') => d().prepare(`SELECT * FROM ${table} WHERE id = ? AND customer_id = ? ${extra}`).get(Number(id) || 0, cidOf(req));

  // ---------------------------------------------------------------- pending (reviewed but not yet authorised) actions
  function pendingPut(req, data) {
    const store = req.session.nbPending || {};
    for (const [k, v] of Object.entries(store)) if (Date.now() - v.at > PENDING_TTL) delete store[k];
    const keys = Object.keys(store);
    if (keys.length >= 5) delete store[keys[0]];
    const token = u.token();
    store[token] = { ...data, at: Date.now(), fails: 0 };
    req.session.nbPending = store;
    return token;
  }
  function pendingGet(req, token) {
    const p = (req.session.nbPending || {})[token];
    if (!p) return null;
    if (Date.now() - p.at > PENDING_TTL) { delete req.session.nbPending[token]; return null; }
    return p;
  }
  function pendingDel(req, token) { if (req.session.nbPending) delete req.session.nbPending[token]; }
  nb.pendingPut = pendingPut; nb.pendingGet = pendingGet; nb.pendingDel = pendingDel;

  // ---------------------------------------------------------------- series helpers for charts
  function dailySeries(accountIds, days) {
    const since = new Date(Date.now() - days * DAY);
    const out = [];
    let total = null;
    for (const id of accountIds) {
      const a = d().prepare('SELECT balance_paise FROM nb_accounts WHERE id = ?').get(id);
      const rows = d().prepare('SELECT posted_at, dir, amount_paise, balance_after FROM nb_txns WHERE account_id = ? AND posted_at >= ? ORDER BY posted_at, id').all(id, since.toISOString());
      const net = rows.reduce((s, r) => s + (r.dir === 'CR' ? r.amount_paise : -r.amount_paise), 0);
      let bal = a.balance_paise - net;
      let k = 0;
      const series = [];
      for (let i = days; i >= 0; i--) {
        const end = new Date(Date.parse(u.istDayStart(new Date(Date.now() - i * DAY))) + DAY).toISOString();
        while (k < rows.length && rows[k].posted_at < end) { bal = rows[k].balance_after; k += 1; }
        series.push({ t: new Date(Date.now() - i * DAY).toISOString(), v: bal });
      }
      total = total ? total.map((p, i) => ({ t: p.t, v: p.v + series[i].v })) : series;
    }
    return total || out;
  }
  function spending(cid, days) {
    const rows = d().prepare(`SELECT t.category AS label, SUM(t.amount_paise) AS value FROM nb_txns t JOIN nb_accounts a ON a.id = t.account_id
      WHERE a.customer_id = ? AND t.dir = 'DR' AND t.posted_at >= ? AND t.category NOT IN ('Self transfer', 'Investments', 'Settlement')
      GROUP BY t.category ORDER BY value DESC`).all(cid, new Date(Date.now() - days * DAY).toISOString());
    const top = rows.slice(0, 5);
    const rest = rows.slice(5).reduce((s, r) => s + r.value, 0);
    if (rest) top.push({ label: 'Other', value: rest });
    return top;
  }
  const txIcon = (t) => ({ UPI: 'qr', POS: 'cart', ATM: 'atm', NEFT: 'transfer', IMPS: 'transfer', IFT: 'transfer', BILLPAY: 'bill', CARDPAY: 'card', FD: 'deposit', INT: 'percent', SYS: 'doc' }[t.channel] || 'rupee');

  // ---------------------------------------------------------------- dashboard
  app.get('/netbanking/dashboard', need, (req, res) => {
    const cid = cidOf(req);
    const accts = accountsOf(cid).map((a) => ({ ...a, spark: dailySeries([a.id], 30).map((p) => p.v) }));
    const recent = d().prepare(`SELECT t.*, a.number FROM nb_txns t JOIN nb_accounts a ON a.id = t.account_id WHERE a.customer_id = ?
      ORDER BY t.posted_at DESC, t.id DESC LIMIT 7`).all(cid);
    const cards = d().prepare('SELECT * FROM nb_cards WHERE customer_id = ? ORDER BY kind DESC, id').all(cid);
    const fds = d().prepare("SELECT * FROM nb_deposits WHERE customer_id = ? AND status = 'ACTIVE' ORDER BY maturity_date").all(cid);
    const notes = d().prepare('SELECT * FROM nb_notifications WHERE customer_id = ? ORDER BY id DESC LIMIT 4').all(cid);
    const bills = d().prepare("SELECT * FROM nb_billers WHERE customer_id = ? AND status = 'ACTIVE' AND due_paise > 0 ORDER BY due_date LIMIT 3").all(cid);
    const c = A.getCustomer(d(), cid);
    const spend = spending(cid, 30);
    const series = dailySeries(accts.map((a) => a.id), 60);
    const inflow = d().prepare(`SELECT COALESCE(SUM(CASE WHEN dir='CR' THEN amount_paise END),0) AS cr, COALESCE(SUM(CASE WHEN dir='DR' THEN amount_paise END),0) AS dr
      FROM nb_txns t JOIN nb_accounts a ON a.id = t.account_id WHERE a.customer_id = ? AND t.posted_at >= ? AND t.category NOT IN ('Self transfer')`).get(cid, new Date(Date.now() - 30 * DAY).toISOString());
    nb.render(req, res, 'dashboard', {
      title: 'Dashboard', accts, recent, cards, fds, notes, bills, spend, series, inflow, txIcon,
      totals: { balance: accts.reduce((s, a) => s + a.balance_paise, 0), fd: fds.reduce((s, f) => s + f.principal_paise, 0),
        cardDue: cards.filter((x) => x.kind === 'CREDIT').reduce((s, x) => s + x.outstanding, 0) },
      prevLogin: c.prev_login_at ? { at: c.prev_login_at, ip: c.prev_login_ip } : null,
    });
  });

  // ---------------------------------------------------------------- accounts & statement
  app.get('/netbanking/accounts', need, (req, res) => {
    const accts = accountsOf(cidOf(req));
    nb.render(req, res, 'accounts', { title: 'Accounts', accts, branchName: require('./seed').BRANCHES });
  });

  function statementQuery(req, acct) {
    const q = req.query;
    const today = u.istDate();
    const dflt = u.istDate(new Date(Date.now() - 30 * DAY));
    const errors = {};
    const iso = (s) => /^\d{4}-\d{2}-\d{2}$/.test(String(s || '')) && !Number.isNaN(Date.parse(s));
    let from = iso(q.from) ? q.from : dflt;
    let to = iso(q.to) ? q.to : today;
    if (q.from && !iso(q.from)) errors.from = 'Use a valid date';
    if (q.to && !iso(q.to)) errors.to = 'Use a valid date';
    if (from > to) { errors.to = 'End date is before start date'; [from, to] = [to, from]; }
    if (Date.parse(to) - Date.parse(from) > 366 * DAY) { errors.from = 'Choose a range of up to 1 year'; from = u.istDate(new Date(Date.parse(to) - 365 * DAY)); }
    const type = ['DR', 'CR'].includes(q.type) ? q.type : 'ALL';
    const search = String(q.q || '').slice(0, 40).trim();
    const fromIso = new Date(Date.parse(`${from}T00:00:00Z`) - u.IST_MS).toISOString();
    const toIso = new Date(Date.parse(`${to}T00:00:00Z`) - u.IST_MS + DAY).toISOString();
    const where = ['account_id = ?', 'posted_at >= ?', 'posted_at < ?'];
    const args = [acct.id, fromIso, toIso];
    if (type !== 'ALL') { where.push('dir = ?'); args.push(type); }
    if (search) { where.push("(narration LIKE ? ESCAPE '\\' OR ref LIKE ? ESCAPE '\\')"); const like = `%${search.replace(/[\\%_]/g, (m) => `\\${m}`)}%`; args.push(like, like); }
    return { from, to, type, search, errors, fromIso, toIso, where: where.join(' AND '), args };
  }

  app.get('/netbanking/accounts/:id', need, (req, res) => {
    const acct = own(req, 'nb_accounts', req.params.id, "AND type != 'GL'");
    if (!acct) return nb.notFound(req, res, 'account');
    const s = statementQuery(req, acct);
    const D = d();
    const total = D.prepare(`SELECT COUNT(*) AS n, COALESCE(SUM(CASE WHEN dir='DR' THEN amount_paise END),0) AS dr,
      COALESCE(SUM(CASE WHEN dir='CR' THEN amount_paise END),0) AS cr FROM nb_txns WHERE ${s.where}`).get(...s.args);
    const pages = Math.max(1, Math.ceil(total.n / PAGE));
    const page = Math.min(pages, Math.max(1, Number.parseInt(req.query.page, 10) || 1));
    const rows = D.prepare(`SELECT * FROM nb_txns WHERE ${s.where} ORDER BY posted_at DESC, id DESC LIMIT ? OFFSET ?`).all(...s.args, PAGE, (page - 1) * PAGE);
    const opening = (D.prepare('SELECT balance_after FROM nb_txns WHERE account_id = ? AND posted_at < ? ORDER BY posted_at DESC, id DESC LIMIT 1').get(acct.id, s.fromIso) || { balance_after: 0 }).balance_after;
    const closing = (D.prepare('SELECT balance_after FROM nb_txns WHERE account_id = ? AND posted_at < ? ORDER BY posted_at DESC, id DESC LIMIT 1').get(acct.id, s.toIso) || { balance_after: 0 }).balance_after;
    const qs = (extra) => new URLSearchParams({ from: s.from, to: s.to, type: s.type, q: s.search, ...extra }).toString();
    nb.render(req, res, 'statement', { title: 'Statement', acct, s, rows, total, page, pages, opening, closing, qs, txIcon, accts: accountsOf(cidOf(req)) });
  });

  /** CSV cell: quote everything and defuse spreadsheet formulas (=, +, -, @, tab, CR). */
  const csvCell = (v) => {
    let s = v == null ? '' : String(v);
    if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
    return `"${s.replace(/"/g, '""')}"`;
  };
  app.get('/netbanking/accounts/:id/statement.csv', need, (req, res) => {
    const acct = own(req, 'nb_accounts', req.params.id, "AND type != 'GL'");
    if (!acct) return nb.notFound(req, res, 'account');
    const s = statementQuery(req, acct);
    const rows = d().prepare(`SELECT * FROM nb_txns WHERE ${s.where} ORDER BY posted_at, id LIMIT 5000`).all(...s.args);
    const amt = (p) => (p / 100).toFixed(2);
    const lines = [['Date', 'Narration', 'Reference', 'Debit (INR)', 'Credit (INR)', 'Balance (INR)'].map(csvCell).join(',')];
    for (const r of rows) {
      lines.push([u.istDate(r.posted_at), r.narration, r.ref, r.dir === 'DR' ? amt(r.amount_paise) : '', r.dir === 'CR' ? amt(r.amount_paise) : '', amt(r.balance_after)].map(csvCell).join(','));
    }
    nb.audit(req, 'nb.statement.download', `account=${u.maskAccount(acct.number)} rows=${rows.length} ${s.from}..${s.to}`);
    res.set('Content-Type', 'text/csv; charset=utf-8');
    res.set('Content-Disposition', `attachment; filename="NeomBank_${u.maskAccount(acct.number)}_${s.from}_${s.to}.csv"`);
    res.set('X-Content-Type-Options', 'nosniff');
    res.send(`﻿${lines.join('\r\n')}\r\n`);
  });

  // ---------------------------------------------------------------- payments: details
  const payees = (cid, kind) => d().prepare(`SELECT * FROM nb_beneficiaries WHERE customer_id = ? AND status = 'ACTIVE' AND kind ${kind === 'NEOM' ? "= 'NEOM'" : "= 'OTHER'"} ORDER BY nickname`).all(cid);

  function payPage(req, res, type, form = {}, error = null, status = 200) {
    const cid = cidOf(req);
    const c = A.getCustomer(d(), cid);
    const list = type === 'neom' ? payees(cid, 'NEOM') : type === 'other' ? payees(cid, 'OTHER') : [];
    const cooling = list.filter((b) => b.cooling_until && Date.parse(b.cooling_until) > Date.now()).map((b) => ({ ...b, left: ops.headroom(d(), c, b).cooling.left }));
    nb.render(req, res, 'pay', { title: 'Transfer money', type, accts: accountsOf(cid), list, cooling, form, error,
      head: ops.headroom(d(), c), limits: ops.LIMITS, recentPays: d().prepare('SELECT * FROM nb_payments WHERE customer_id = ? ORDER BY id DESC LIMIT 5').all(cid) }, status);
  }
  app.get('/netbanking/pay', need, (req, res) => {
    const type = ['own', 'neom', 'other'].includes(req.query.type) ? req.query.type : 'neom';
    const form = {};
    if (req.query.payee) form.beneficiaryId = String(req.query.payee);
    if (req.query.from) form.fromAccountId = String(req.query.from);
    payPage(req, res, type, form);
  });

  app.post('/netbanking/pay', need, (req, res) => {
    const type = ['own', 'neom', 'other'].includes(req.body.type) ? req.body.type : 'neom';
    const b = req.body;
    const form = { fromAccountId: b.fromAccountId, toAccountId: b.toAccountId, beneficiaryId: b.beneficiaryId, mode: b.mode, amount: b.amount, remarks: b.remarks };
    try {
      const amount = u.parseAmount(b.amount, 'Amount');
      const remarks = sec.v.str(b.remarks, 'Remarks', { max: 30, required: false, pattern: /^[^<>]*$/ });
      const kind = type === 'own' ? 'OWN' : type === 'neom' ? 'NEOM' : sec.v.oneOf(b.mode, 'Mode', ['IMPS', 'NEFT']);
      const p = { kind, fromAccountId: Number(b.fromAccountId), toAccountId: Number(b.toAccountId) || null, beneficiaryId: Number(b.beneficiaryId) || null, amount, remarks };
      ops.prepare(d(), cidOf(req), p);
      const token = pendingPut(req, { kind: 'PAY', p, back: `/netbanking/pay?type=${type}` });
      return res.redirect(303, `/netbanking/review/${token}`);
    } catch (e) {
      if (e instanceof BankError && e.code === 'NOT_FOUND') return nb.notFound(req, res, 'payment target');
      if (e instanceof sec.ValidationError) return payPage(req, res, type, form, e.message, 400);
      throw e;
    }
  });

  // ---------------------------------------------------------------- review -> authorise -> receipt (shared by every payment)
  function describe(req, pend) {
    const x = ops.prepare(d(), cidOf(req), pend.p);
    return { x, kindLabel: ops.KIND_LABEL[pend.p.kind], from: x.from, payeeName: x.payeeName, payeeDetail: x.payeeDetail, amount: x.amount,
      remarks: x.remarks, eta: ['NEFT'].includes(pend.p.kind) ? 'Next NEFT batch (every 30 minutes)' : pend.p.kind === 'IMPS' ? 'Immediate (IMPS)' : 'Immediate' };
  }
  const doneRef = (req, token) => d().prepare('SELECT ref FROM nb_payments WHERE idem_key = ? AND customer_id = ?').get(token, cidOf(req));

  app.get('/netbanking/review/:token', need, nb.handle((req, res) => {
    const done = doneRef(req, req.params.token);
    if (done) return res.redirect(`/netbanking/receipt/${done.ref}`);
    const pend = pendingGet(req, req.params.token);
    if (!pend || pend.kind !== 'PAY') { nb.flash(req, 'info', 'That request has expired. Please start again.'); return res.redirect('/netbanking/pay'); }
    let info;
    try { info = describe(req, pend); } catch (e) { pendingDel(req, req.params.token); throw e; }
    return nb.render(req, res, 'review', { title: 'Review', token: req.params.token, pend, ...info });
  }, '/netbanking/pay'));

  app.post('/netbanking/review/:token/cancel', need, (req, res) => {
    const pend = pendingGet(req, req.params.token);
    pendingDel(req, req.params.token);
    nb.flash(req, 'info', 'Cancelled. No money has moved.');
    res.redirect(pend && pend.back ? pend.back : '/netbanking/dashboard');
  });

  app.get('/netbanking/authorise/:token', need, nb.handle((req, res) => {
    const done = doneRef(req, req.params.token);
    if (done) return res.redirect(`/netbanking/receipt/${done.ref}`);
    const pend = pendingGet(req, req.params.token);
    if (!pend) { nb.flash(req, 'info', 'That request has expired. Please start again.'); return res.redirect('/netbanking/dashboard'); }
    if (pend.kind === 'CONTACT') return nb.render(req, res, 'authorise', { title: 'Authorise', token: req.params.token, pend, contact: true, error: null });
    const info = describe(req, pend);
    return nb.render(req, res, 'authorise', { title: 'Authorise', token: req.params.token, pend, ...info, error: null });
  }, '/netbanking/pay'));

  app.post('/netbanking/authorise/:token', need, nb.handle((req, res) => {
    const token = req.params.token;
    const cid = cidOf(req);
    const done = doneRef(req, token);
    if (done) return res.redirect(303, `/netbanking/receipt/${done.ref}`); // double submit / refresh: never pay twice
    const pend = pendingGet(req, token);
    if (!pend) { nb.flash(req, 'info', 'That request has expired or was already completed.'); return res.redirect(303, '/netbanking/dashboard'); }
    if (!A.verifyOtp(d(), cid, req.body.code)) {
      pend.fails += 1;
      nb.audit(req, 'nb.otp.failed', `step-up for ${pend.kind === 'PAY' ? ops.KIND_LABEL[pend.p.kind] : 'contact update'} (${pend.fails}/3)`);
      if (pend.fails >= 3) {
        pendingDel(req, token);
        ops.notify(d(), cid, 'SECURITY', 'Request cancelled', 'Three incorrect codes were entered while authorising a request. It was cancelled; no money moved.');
        nb.flash(req, 'err', 'Too many incorrect codes. The request was cancelled and no money has moved.');
        return res.redirect(303, '/netbanking/dashboard');
      }
      const extra = pend.kind === 'CONTACT' ? { contact: true } : describe(req, pend);
      return nb.render(req, res, 'authorise', { title: 'Authorise', token, pend, ...extra,
        error: 'That code is incorrect or was already used. Wait for the next code in your app and try again.' }, 401);
    }
    if (pend.kind === 'CONTACT') return nb.completeContact(req, res, token, pend);
    let r;
    try {
      r = ops.execute(d(), cid, pend.p, token);
    } catch (e) {
      pendingDel(req, token);
      if (e instanceof BankError && e.code !== 'NOT_FOUND') nb.audit(req, 'nb.payment.refused', `${pend.p.kind} ${e.code}`);
      throw e;
    }
    pendingDel(req, token);
    const p = r.payment;
    if (!r.duplicate) {
      const action = { OWN: 'nb.transfer.own', NEOM: 'nb.transfer.intra', NEFT: 'nb.transfer.neft', IMPS: 'nb.transfer.imps', BILL: 'nb.bill.paid', CARD: 'nb.card.bill_paid' }[p.kind];
      nb.audit(req, action, `ref=${p.ref} amount=${u.inr(p.amount_paise)} from=${u.maskAccount(d().prepare('SELECT number FROM nb_accounts WHERE id = ?').get(p.from_account_id).number)} to=${p.payee_detail.split(' · ').slice(-2).join(' ')} status=${p.status}`);
      if (r.toCustomer && r.toCustomer !== cid) nb.audit(r.toCustomer, 'nb.transfer.intra_credit', `ref=${p.ref} amount=${u.inr(p.amount_paise)}`);
    }
    return res.redirect(303, `/netbanking/receipt/${p.ref}`);
  }, (req) => {
    const pend = pendingGet(req, req.params.token);
    return pend && pend.back ? pend.back : '/netbanking/pay';
  }));

  app.get('/netbanking/receipt/:ref', need, (req, res) => {
    const p = d().prepare('SELECT * FROM nb_payments WHERE ref = ? AND customer_id = ?').get(String(req.params.ref), cidOf(req));
    if (!p) return nb.notFound(req, res, 'receipt');
    const from = d().prepare('SELECT * FROM nb_accounts WHERE id = ?').get(p.from_account_id);
    nb.render(req, res, 'receipt', { title: 'Receipt', p, from, kindLabel: ops.KIND_LABEL[p.kind], statusLabel: ops.STATUS_LABEL[p.status] });
  });

  app.get('/netbanking/payments', need, (req, res) => {
    const rows = d().prepare('SELECT * FROM nb_payments WHERE customer_id = ? ORDER BY id DESC LIMIT 100').all(cidOf(req));
    nb.render(req, res, 'payments', { title: 'Payment history', rows, KIND: ops.KIND_LABEL, STATUS: ops.STATUS_LABEL });
  });

  // ---------------------------------------------------------------- payees
  app.get('/netbanking/payees', need, (req, res) => {
    const rows = d().prepare("SELECT * FROM nb_beneficiaries WHERE customer_id = ? AND status != 'DELETED' ORDER BY status DESC, nickname").all(cidOf(req));
    nb.render(req, res, 'payees', { title: 'Payees', rows, coolCap: ops.LIMITS.coolingCap, coolHours: ops.LIMITS.coolingHours() });
  });
  app.get('/netbanking/payees/new', need, (req, res) => nb.render(req, res, 'payee-new', { title: 'Add payee', form: { kind: req.query.kind === 'other' ? 'OTHER' : 'NEOM' }, errors: {}, coolCap: ops.LIMITS.coolingCap, coolHours: ops.LIMITS.coolingHours() }));

  app.post('/netbanking/payees', need, (req, res) => {
    const cid = cidOf(req);
    const b = req.body;
    const form = { kind: b.kind === 'OTHER' ? 'OTHER' : 'NEOM', nickname: b.nickname, name: b.name, account: b.account, account2: b.account2, ifsc: String(b.ifsc || '').toUpperCase().trim(), bank: b.bank };
    const errors = {};
    const nick = String(b.nickname || '').trim();
    const name = String(b.name || '').trim().replace(/\s+/g, ' ');
    const acct = String(b.account || '').replace(/\s+/g, '');
    if (!/^[A-Za-z0-9 .'-]{2,30}$/.test(nick)) errors.nickname = 'Use 2–30 letters or numbers';
    if (!/^[A-Za-z][A-Za-z .'-]{1,59}$/.test(name)) errors.name = 'Enter the name as on the bank account';
    if (!/^\d{9,18}$/.test(acct)) errors.account = 'Account numbers are 9 to 18 digits';
    else if (String(b.account2 || '').replace(/\s+/g, '') !== acct) errors.account2 = 'Account numbers do not match';
    if (!/^[A-Z]{4}0[A-Z0-9]{6}$/.test(form.ifsc)) errors.ifsc = 'IFSC is 11 characters, e.g. NEOM0000101';
    else if (form.kind === 'NEOM' && !form.ifsc.startsWith('NEOM')) errors.ifsc = 'Neom Bank IFSC codes start with NEOM';
    else if (form.kind === 'OTHER' && form.ifsc.startsWith('NEOM')) errors.ifsc = 'For a Neom Bank account choose “Neom Bank account”';
    let bankName = 'Neom Bank';
    if (form.kind === 'OTHER') {
      bankName = String(b.bank || '').trim();
      if (!/^[A-Za-z][A-Za-z0-9 .&()'-]{2,59}$/.test(bankName)) errors.bank = 'Enter the bank name';
    }
    const page = (status, error) => nb.render(req, res, 'payee-new', { title: 'Add payee', form, errors, error, coolCap: ops.LIMITS.coolingCap, coolHours: ops.LIMITS.coolingHours() }, status);
    if (Object.keys(errors).length) return page(400, 'Please correct the highlighted fields.');

    let target = null;
    if (form.kind === 'NEOM') {
      target = d().prepare("SELECT a.*, c.name AS holder FROM nb_accounts a JOIN nb_customers c ON c.id = a.customer_id WHERE a.number = ? AND a.type != 'GL' AND a.status = 'ACTIVE'").get(acct);
      const first = (s) => String(s).toLowerCase().split(' ')[0];
      if (!target || first(target.holder) !== first(name)) {
        nb.audit(req, 'nb.payee.verify_failed', 'Neom account/name did not verify');
        return page(400, 'We could not verify this account number and name with Neom Bank records.');
      }
      if (target.customer_id === cid) return page(400, 'This is your own account. Use “Own accounts” to move money between your accounts.');
    }
    const existing = d().prepare("SELECT account_enc, ifsc FROM nb_beneficiaries WHERE customer_id = ? AND status != 'DELETED'").all(cid);
    if (existing.length >= 50) return page(400, 'You can save up to 50 payees. Delete one to add another.');
    if (existing.some((e) => e.ifsc === form.ifsc && u.open(e.account_enc) === acct)) return page(400, 'This payee is already saved.');

    const info = d().prepare(`INSERT INTO nb_beneficiaries (customer_id, kind, nickname, name, account_enc, account_last4, ifsc, bank_name, target_account_id, status, created_at)
      VALUES (?,?,?,?,?,?,?,?,?,'PENDING',?)`).run(cid, form.kind, nick, target ? target.holder : name, u.seal(acct), acct.slice(-4), form.ifsc, bankName, target ? target.id : null, new Date().toISOString());
    const id = Number(info.lastInsertRowid);
    nb.audit(req, 'nb.payee.added', `payee#${id} ${form.kind} ${u.maskAccount(acct)} ${form.ifsc} (pending activation)`);
    return res.redirect(303, `/netbanking/payees/${id}/activate`);
  });

  app.get('/netbanking/payees/:id/activate', need, (req, res) => {
    const ben = own(req, 'nb_beneficiaries', req.params.id, "AND status != 'DELETED'");
    if (!ben) return nb.notFound(req, res, 'payee');
    if (ben.status === 'ACTIVE') return res.redirect('/netbanking/payees');
    nb.render(req, res, 'payee-activate', { title: 'Activate payee', ben, error: null, coolCap: ops.LIMITS.coolingCap, coolHours: ops.LIMITS.coolingHours() });
  });
  app.post('/netbanking/payees/:id/activate', need, (req, res) => {
    const cid = cidOf(req);
    const ben = own(req, 'nb_beneficiaries', req.params.id, "AND status != 'DELETED'");
    if (!ben) return nb.notFound(req, res, 'payee');
    if (ben.status === 'ACTIVE') return res.redirect(303, '/netbanking/payees');
    if (!A.verifyOtp(d(), cid, req.body.code)) {
      nb.audit(req, 'nb.otp.failed', `payee#${ben.id} activation`);
      return nb.render(req, res, 'payee-activate', { title: 'Activate payee', ben, error: 'That code is incorrect or was already used. Enter the current code.', coolCap: ops.LIMITS.coolingCap, coolHours: ops.LIMITS.coolingHours() }, 401);
    }
    const t = new Date();
    const coolUntil = new Date(t.getTime() + ops.LIMITS.coolingHours() * 3600000).toISOString();
    d().prepare("UPDATE nb_beneficiaries SET status = 'ACTIVE', activated_at = ?, cooling_until = ? WHERE id = ?").run(t.toISOString(), coolUntil, ben.id);
    ops.notify(d(), cid, 'SECURITY', 'New payee added', `${ben.nickname} (${u.maskAccount(ben.account_last4)}, ${ben.ifsc}) is active. Up to ${u.inr(ops.LIMITS.coolingCap, { decimals: 0 })} in the first ${ops.LIMITS.coolingHours()} hours.`);
    nb.audit(req, 'nb.payee.activated', `payee#${ben.id} activated with OTP; cooling until ${coolUntil}`);
    nb.flash(req, 'ok', `${ben.nickname} is ready. Up to ${u.inr(ops.LIMITS.coolingCap, { decimals: 0 })} can be sent in the first ${ops.LIMITS.coolingHours()} hours.`);
    return res.redirect(303, `/netbanking/pay?type=${ben.kind === 'NEOM' ? 'neom' : 'other'}&payee=${ben.id}`);
  });
  app.post('/netbanking/payees/:id/delete', need, (req, res) => {
    const ben = own(req, 'nb_beneficiaries', req.params.id, "AND status != 'DELETED'");
    if (!ben) return nb.notFound(req, res, 'payee');
    d().prepare("UPDATE nb_beneficiaries SET status = 'DELETED' WHERE id = ?").run(ben.id);
    nb.audit(req, 'nb.payee.deleted', `payee#${ben.id}`);
    nb.flash(req, 'ok', `${ben.nickname} was removed from your payees.`);
    res.redirect(303, '/netbanking/payees');
  });

  // ---------------------------------------------------------------- bills
  app.get('/netbanking/bills', need, (req, res) => {
    const rows = d().prepare("SELECT * FROM nb_billers WHERE customer_id = ? AND status = 'ACTIVE' ORDER BY due_paise = 0, due_date").all(cidOf(req));
    const paid = d().prepare("SELECT * FROM nb_payments WHERE customer_id = ? AND kind = 'BILL' ORDER BY id DESC LIMIT 8").all(cidOf(req));
    nb.render(req, res, 'bills', { title: 'Bill payments', rows, paid, BILL_ICON });
  });
  app.get('/netbanking/bills/new', need, (req, res) => nb.render(req, res, 'biller-new', { title: 'Add biller', BILLERS, form: { category: BILLERS[req.query.category] ? req.query.category : 'Electricity' }, errors: {} }));
  app.post('/netbanking/bills', need, (req, res) => {
    const cid = cidOf(req);
    const b = req.body;
    const form = { category: b.category, provider: b.provider, consumer: b.consumer, nickname: b.nickname };
    const errors = {};
    const cat = BILLERS[b.category];
    if (!cat) errors.category = 'Choose a category';
    else if (!cat.providers.includes(b.provider)) errors.provider = 'Choose a biller';
    const consumer = String(b.consumer || '').replace(/\s+/g, '').toUpperCase();
    if (cat && !cat.re.test(consumer)) errors.consumer = cat.hint;
    const nick = String(b.nickname || '').trim();
    if (!/^[A-Za-z0-9 .'-]{2,30}$/.test(nick)) errors.nickname = 'Use 2–30 letters or numbers';
    if (Object.keys(errors).length) return nb.render(req, res, 'biller-new', { title: 'Add biller', BILLERS, form, errors, error: 'Please correct the highlighted fields.' }, 400);
    // Bill fetch: the biller returns the current amount due for this consumer number.
    const h = [...consumer].reduce((s, ch) => (s * 31 + ch.charCodeAt(0)) % 100000, 7);
    const base = { Electricity: 90000, 'Mobile postpaid': 49900, Broadband: 70800, 'Piped gas': 40000, 'Credit card': 500000 }[b.category];
    const due = base + (h % 5) * 23500 + (h % 97) * 100;
    const t = new Date();
    const info = d().prepare(`INSERT INTO nb_billers (customer_id, category, provider, consumer_enc, consumer_mask, nickname, due_paise, due_date, bill_period, created_at)
      VALUES (?,?,?,?,?,?,?,?,?,?)`).run(cid, b.category, b.provider, u.seal(consumer), `XXXX${consumer.slice(-4)}`, nick, due,
      new Date(t.getTime() + 9 * DAY).toISOString(), `${u.MONTHS[(t.getMonth() + 11) % 12]} ${t.getFullYear()}`, t.toISOString());
    nb.audit(req, 'nb.biller.added', `biller#${info.lastInsertRowid} ${b.category}`);
    nb.flash(req, 'ok', `${nick} added. Current bill: ${u.inr(due)}.`);
    return res.redirect(303, '/netbanking/bills');
  });
  app.post('/netbanking/bills/:id/delete', need, (req, res) => {
    const bl = own(req, 'nb_billers', req.params.id, "AND status = 'ACTIVE'");
    if (!bl) return nb.notFound(req, res, 'biller');
    d().prepare("UPDATE nb_billers SET status = 'DELETED' WHERE id = ?").run(bl.id);
    nb.audit(req, 'nb.biller.deleted', `biller#${bl.id}`);
    nb.flash(req, 'ok', `${bl.nickname} removed.`);
    res.redirect(303, '/netbanking/bills');
  });

  function quickPay(req, res, opts, form = {}, error = null, status = 200) {
    nb.render(req, res, 'quickpay', { title: opts.title, accts: accountsOf(cidOf(req)), form, error, ...opts }, status);
  }
  const billOpts = (bl) => ({ title: 'Pay bill', action: `/netbanking/bills/${bl.id}/pay`, back: '/netbanking/bills', icon: BILL_ICON[bl.category] || 'bill',
    payee: bl.nickname, payeeSub: `${bl.provider} · ${bl.consumer_mask}`,
    options: bl.due_paise > 0 ? [['due', `Amount due · ${bl.bill_period}`, bl.due_paise, bl.due_date ? `Due ${u.fmtDate(bl.due_date)}` : '']] : [] });
  app.get('/netbanking/bills/:id/pay', need, (req, res) => {
    const bl = own(req, 'nb_billers', req.params.id, "AND status = 'ACTIVE'");
    if (!bl) return nb.notFound(req, res, 'biller');
    quickPay(req, res, billOpts(bl), { choice: bl.due_paise > 0 ? 'due' : 'other' });
  });
  app.post('/netbanking/bills/:id/pay', need, (req, res) => {
    const bl = own(req, 'nb_billers', req.params.id, "AND status = 'ACTIVE'");
    if (!bl) return nb.notFound(req, res, 'biller');
    const form = { fromAccountId: req.body.fromAccountId, choice: req.body.choice, amount: req.body.amount };
    try {
      const amount = req.body.choice === 'due' && bl.due_paise > 0 ? bl.due_paise : u.parseAmount(req.body.amount, 'Amount');
      const p = { kind: 'BILL', fromAccountId: Number(req.body.fromAccountId), billerId: bl.id, amount };
      ops.prepare(d(), cidOf(req), p);
      return res.redirect(303, `/netbanking/review/${pendingPut(req, { kind: 'PAY', p, back: `/netbanking/bills/${bl.id}/pay` })}`);
    } catch (e) {
      if (e instanceof BankError && e.code === 'NOT_FOUND') return nb.notFound(req, res, 'account');
      if (e instanceof sec.ValidationError) return quickPay(req, res, billOpts(bl), form, e.message, 400);
      throw e;
    }
  });

  // ---------------------------------------------------------------- cards
  app.get('/netbanking/cards', need, (req, res) => {
    const cards = d().prepare('SELECT * FROM nb_cards WHERE customer_id = ? ORDER BY kind, id').all(cidOf(req));
    nb.render(req, res, 'cards', { title: 'Cards', cards, CARD_STATUS: ops.CARD_STATUS });
  });
  app.get('/netbanking/cards/:id', need, (req, res) => {
    const card = own(req, 'nb_cards', req.params.id);
    if (!card) return nb.notFound(req, res, 'card');
    const txns = card.kind === 'CREDIT'
      ? d().prepare('SELECT * FROM nb_card_txns WHERE card_id = ? ORDER BY posted_at DESC LIMIT 12').all(card.id)
      : d().prepare("SELECT posted_at, dir, amount_paise, narration AS merchant, category FROM nb_txns WHERE account_id = ? AND channel IN ('POS','ATM') ORDER BY posted_at DESC LIMIT 12").all(card.account_id);
    const acct = card.account_id ? d().prepare('SELECT * FROM nb_accounts WHERE id = ?').get(card.account_id) : null;
    nb.render(req, res, 'card', { title: card.product, card, txns, acct, CARD_STATUS: ops.CARD_STATUS, CAPS: ops.CARD_CAPS });
  });
  for (const action of ['block', 'unblock', 'hotlist']) {
    app.post(`/netbanking/cards/:id/${action}`, need, nb.handle((req, res) => {
      const card = own(req, 'nb_cards', req.params.id);
      if (!card) return nb.notFound(req, res, 'card');
      if (action === 'hotlist' && req.body.confirm !== 'yes') throw new sec.ValidationError('Tick the box to confirm the card is lost or stolen.');
      const updated = ops.setCardStatus(d(), cidOf(req), card.id, action);
      nb.audit(req, `nb.card.${action === 'hotlist' ? 'reported_lost' : action}`, `card#${card.id} ${u.maskAccount(card.last4)} -> ${updated.status}`);
      nb.flash(req, action === 'unblock' ? 'ok' : 'info', { block: 'Card temporarily blocked. All transactions will be declined until you unblock it.',
        unblock: 'Card unblocked and ready to use.', hotlist: 'Card blocked permanently. A replacement card request has been raised.' }[action]);
      return res.redirect(303, `/netbanking/cards/${card.id}`);
    }, (req) => `/netbanking/cards/${Number(req.params.id) || 0}`));
  }
  app.post('/netbanking/cards/:id/controls', need, nb.handle((req, res) => {
    const card = own(req, 'nb_cards', req.params.id);
    if (!card) return nb.notFound(req, res, 'card');
    const b = req.body;
    const lim = (k, name) => u.parseAmount(b[k], name, { min: 0, max: ops.CARD_CAPS[k] });
    const ctl = { atm_on: sec.v.bool(b.atm_on), pos_on: sec.v.bool(b.pos_on), online_on: sec.v.bool(b.online_on), intl_on: sec.v.bool(b.intl_on),
      contactless_on: sec.v.bool(b.contactless_on), atm_limit: lim('atm_limit', 'ATM limit'), pos_limit: lim('pos_limit', 'Shop (POS) limit'), online_limit: lim('online_limit', 'Online limit') };
    ops.setCardControls(d(), cidOf(req), card.id, ctl);
    const on = ['atm_on', 'pos_on', 'online_on', 'intl_on', 'contactless_on'].filter((k) => ctl[k]).map((k) => k.replace('_on', '')).join(',');
    nb.audit(req, 'nb.card.controls', `card#${card.id} channels=[${on}] atm=${ctl.atm_limit / 100} pos=${ctl.pos_limit / 100} online=${ctl.online_limit / 100}`);
    nb.flash(req, 'ok', 'Card controls saved. They apply immediately.');
    return res.redirect(303, `/netbanking/cards/${card.id}`);
  }, (req) => `/netbanking/cards/${Number(req.params.id) || 0}`));

  const cardOpts = (card) => ({ title: 'Pay card bill', action: `/netbanking/cards/${card.id}/pay`, back: `/netbanking/cards/${card.id}`, icon: 'card',
    payee: card.product, payeeSub: u.maskCard(card.last4),
    options: [['total', 'Total outstanding', card.outstanding, ''], ['min', 'Minimum due', Math.min(card.min_due, card.outstanding), card.due_date ? `Due ${u.fmtDate(card.due_date)}` : '']].filter((o) => o[2] > 0) });
  app.get('/netbanking/cards/:id/pay', need, (req, res) => {
    const card = own(req, 'nb_cards', req.params.id, "AND kind = 'CREDIT'");
    if (!card) return nb.notFound(req, res, 'card');
    quickPay(req, res, cardOpts(card), { choice: 'total' });
  });
  app.post('/netbanking/cards/:id/pay', need, (req, res) => {
    const card = own(req, 'nb_cards', req.params.id, "AND kind = 'CREDIT'");
    if (!card) return nb.notFound(req, res, 'card');
    const form = { fromAccountId: req.body.fromAccountId, choice: req.body.choice, amount: req.body.amount };
    try {
      const opt = cardOpts(card).options.find((o) => o[0] === req.body.choice);
      const amount = opt ? opt[2] : u.parseAmount(req.body.amount, 'Amount');
      const p = { kind: 'CARD', fromAccountId: Number(req.body.fromAccountId), cardId: card.id, amount };
      ops.prepare(d(), cidOf(req), p);
      return res.redirect(303, `/netbanking/review/${pendingPut(req, { kind: 'PAY', p, back: `/netbanking/cards/${card.id}/pay` })}`);
    } catch (e) {
      if (e instanceof BankError && e.code === 'NOT_FOUND') return nb.notFound(req, res, 'account');
      if (e instanceof sec.ValidationError) return quickPay(req, res, cardOpts(card), form, e.message, 400);
      throw e;
    }
  });

  // ---------------------------------------------------------------- fixed deposits
  app.get('/netbanking/deposits', need, (req, res) => {
    const rows = d().prepare('SELECT * FROM nb_deposits WHERE customer_id = ? ORDER BY status, opened_at DESC').all(cidOf(req));
    nb.render(req, res, 'deposits', { title: 'Deposits', rows });
  });
  function fdForm(req, res, form = {}, error = null, status = 200) {
    const c = A.getCustomer(d(), cidOf(req));
    nb.render(req, res, 'deposit-new', { title: 'Open fixed deposit', accts: accountsOf(c.id), form, error, senior: !!c.senior }, status);
  }
  app.get('/netbanking/deposits/new', need, (req, res) => fdForm(req, res, { days: '456' }));
  app.post('/netbanking/deposits/new', need, (req, res) => {
    const form = { accountId: req.body.accountId, amount: req.body.amount, days: req.body.days };
    try {
      const amount = u.parseAmount(req.body.amount, 'Deposit amount', { min: 1000000, max: 1000000000 });
      const days = sec.v.int(req.body.days, 'Tenure', { min: 7, max: 3650 });
      const acct = ops.ownAccount(d(), cidOf(req), req.body.accountId);
      if (amount > acct.balance_paise) throw new BankError(`Insufficient available balance. Available: ${u.inr(acct.balance_paise)}.`);
      const token = pendingPut(req, { kind: 'FD', accountId: acct.id, amount, days, back: '/netbanking/deposits/new' });
      return res.redirect(303, `/netbanking/deposits/review/${token}`);
    } catch (e) {
      if (e instanceof BankError && e.code === 'NOT_FOUND') return nb.notFound(req, res, 'account');
      if (e instanceof sec.ValidationError) return fdForm(req, res, form, e.message, 400);
      throw e;
    }
  });
  app.get('/netbanking/deposits/review/:token', need, (req, res) => {
    const pend = pendingGet(req, req.params.token);
    if (!pend || pend.kind !== 'FD') { nb.flash(req, 'info', 'That request has expired or was already completed.'); return res.redirect('/netbanking/deposits'); }
    const c = A.getCustomer(d(), cidOf(req));
    const acct = ops.ownAccount(d(), c.id, pend.accountId);
    nb.render(req, res, 'deposit-review', { title: 'Confirm deposit', token: req.params.token, pend, acct, q: ops.fdQuote(c, pend.amount, pend.days), senior: !!c.senior });
  });
  app.post('/netbanking/deposits/review/:token', need, nb.handle((req, res) => {
    const pend = pendingGet(req, req.params.token);
    if (!pend || pend.kind !== 'FD') { nb.flash(req, 'info', 'That request has expired or was already completed.'); return res.redirect(303, '/netbanking/deposits'); }
    pendingDel(req, req.params.token); // one booking per review, even on double submit
    const fd = ops.openFd(d(), cidOf(req), pend);
    nb.audit(req, 'nb.fd.opened', `${fd.number} amount=${u.inr(fd.principal_paise)} days=${fd.tenure_days} rate=${rates.pct(fd.rate_bps)}`);
    nb.flash(req, 'ok', `Fixed deposit ${fd.number} opened.`);
    return res.redirect(303, `/netbanking/deposits/${fd.id}`);
  }, '/netbanking/deposits/new'));
  app.get('/netbanking/deposits/:id', need, (req, res) => {
    const fd = own(req, 'nb_deposits', req.params.id);
    if (!fd) return nb.notFound(req, res, 'deposit');
    const c = A.getCustomer(d(), cidOf(req));
    const acct = d().prepare('SELECT * FROM nb_accounts WHERE id = ?').get(fd.account_id);
    nb.render(req, res, 'deposit', { title: `Deposit ${fd.number}`, fd, acct, quote: fd.status === 'ACTIVE' ? rates.prematureQuote(fd, Date.now(), !!c.senior) : null, closing: req.query.close === '1' });
  });
  app.post('/netbanking/deposits/:id/close', need, nb.handle((req, res) => {
    const fd = own(req, 'nb_deposits', req.params.id);
    if (!fd) return nb.notFound(req, res, 'deposit');
    const r = ops.closeFd(d(), cidOf(req), fd.id);
    nb.audit(req, 'nb.fd.closed_early', `${fd.number} held=${r.quote.heldDays}d rate=${rates.pct(r.quote.bps)} payout=${u.inr(r.quote.payout)}`);
    nb.flash(req, 'ok', `${fd.number} closed. ${u.inr(r.quote.payout)} credited to your account.`);
    return res.redirect(303, `/netbanking/deposits/${fd.id}`);
  }, (req) => `/netbanking/deposits/${Number(req.params.id) || 0}`));

  nb.accountsOf = accountsOf;
  nb.own = own;
  nb.label = label;
};

module.exports.BILLERS = BILLERS;
