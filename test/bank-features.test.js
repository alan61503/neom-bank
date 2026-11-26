'use strict';
// Statements and CSV export, FD maths and lifecycle, card controls, payees, service
// requests, password policy, PII encryption.
const { test, before, after } = require('node:test');
const assert = require('node:assert');
const rates = require('../lib/bank/rates');
const ops = require('../lib/bank/ops');
const u = require('../lib/bank/util');
const L = require('../lib/bank/ledger');
const { setupBank, C, PW } = require('./bank-helpers');

const ctx = setupBank('features');
before(async () => {
  await ctx.start();
  for (const id of Object.values(C)) ctx.enrol(id);
});
after(() => ctx.stop());

test('statement filters, search and pagination', async () => {
  const a = await ctx.nb().login(C.ananya);
  const id = ctx.account(C.ananya).id;
  const all = await a.get(`/netbanking/accounts/${id}?from=${u.istDate(new Date(Date.now() - 95 * 86400000))}`);
  assert.strictEqual(all.status, 200);
  assert.match(all.text, /page 1 of [2-9]/);
  const sal = await a.get(`/netbanking/accounts/${id}?from=${u.istDate(new Date(Date.now() - 95 * 86400000))}&type=CR&q=SALARY`);
  assert.match(sal.text, /HALCYON SOFTWORKS/);
  assert.doesNotMatch(sal.text, /UPI\/DR/);
  const bad = await a.get(`/netbanking/accounts/${id}?from=2026-13-45&q=%25%27--`);
  assert.strictEqual(bad.status, 200);
  assert.match(bad.text, /Use a valid date/);
});

test('CSV export neutralises spreadsheet formulas', async () => {
  const a = await ctx.nb().login(C.ananya);
  const acct = ctx.account(C.ananya);
  const pid = ctx.D().prepare("SELECT id FROM nb_beneficiaries WHERE customer_id = ? AND kind = 'NEOM' AND status = 'ACTIVE'").get(C.ananya).id;
  const r = await a.pay({ type: 'neom', fromAccountId: acct.id, beneficiaryId: pid, amount: '10', remarks: '=HYPERLINK("http://x")' });
  assert.strictEqual(r.status, 303);
  // a narration that itself starts with a formula character
  ctx.D().prepare("UPDATE nb_txns SET narration = '+cmd|''/C calc''!A0' WHERE id = (SELECT id FROM nb_txns WHERE account_id = ? ORDER BY posted_at DESC, id DESC LIMIT 1 OFFSET 1)").run(acct.id);
  const csv = await a.get(`/netbanking/accounts/${acct.id}/statement.csv`);
  assert.strictEqual(csv.status, 200);
  assert.match(csv.headers.get('content-type'), /text\/csv/);
  assert.match(csv.headers.get('content-disposition'), /attachment; filename="NeomBank_XXXX\d{4}_/);
  const lines = csv.text.trim().split('\r\n');
  assert.ok(lines.length > 5);
  for (const line of lines.slice(1)) {
    for (const cell of line.match(/"(?:[^"]|"")*"/g)) assert.doesNotMatch(cell, /^"[=+\-@\t\r]/, `formula cell: ${cell}`);
  }
  assert.ok(lines.some((l) => l.includes('"\'+cmd')), 'formula prefixed with apostrophe');
  assert.ok(lines.some((l) => l.includes('=HYPERLINK') && !/,"=HYP/.test(l)));
});

test('FD maths: simple interest under 181 days, quarterly compounding above, premature penalty', () => {
  assert.strictEqual(rates.maturityPaise(10000000, 700, 365), 10718590); // ₹1,00,000 @ 7% for 1 yr, quarterly
  assert.strictEqual(rates.maturityPaise(10000000, 350, 30), 10028767); // simple
  assert.strictEqual(rates.fdRateBps(456), 725);
  assert.strictEqual(rates.fdRateBps(456, true), 775);
  assert.strictEqual(rates.fdRateBps(6), null);
  const fd = { principal_paise: 10000000, rate_bps: 725, opened_at: new Date(Date.now() - 100 * 86400000).toISOString() };
  const q = rates.prematureQuote(fd);
  assert.strictEqual(q.heldDays, 100);
  assert.strictEqual(q.bps, 525 - 100); // 91-180 day card rate less 1%
  assert.strictEqual(q.payout, rates.maturityPaise(10000000, 425, 100));
  assert.strictEqual(rates.prematureQuote({ ...fd, opened_at: new Date(Date.now() - 3 * 86400000).toISOString() }).payout, 10000000, 'no interest under 7 days');
  assert.strictEqual(Math.round(rates.emi(5000000, 855, 240)), 43550); // ₹50 lakh, 8.55%, 20 years
});

test('open an FD (debit + deposit at the published rate) and close it early (principal + interest back)', async () => {
  const m = await ctx.nb().login(C.meera); // senior citizen
  const acct = ctx.account(C.meera);
  const before = acct.balance_paise;
  const r = await m.post('/netbanking/deposits/new', { accountId: acct.id, amount: '50000', days: '456' });
  assert.strictEqual(r.status, 303);
  const rev = await m.get(r.location);
  assert.match(rev.text, /7\.75% p\.a\./);
  const done = await m.post(r.location, {});
  assert.strictEqual(done.status, 303);
  const again = await m.post(r.location, {});
  assert.strictEqual(again.location, '/netbanking/deposits', 'second submit does not book twice');
  const fd = ctx.D().prepare('SELECT * FROM nb_deposits WHERE customer_id = ? ORDER BY id DESC LIMIT 1').get(C.meera);
  assert.strictEqual(fd.rate_bps, 775);
  assert.strictEqual(fd.maturity_paise, rates.maturityPaise(5000000, 775, 456));
  assert.strictEqual(ctx.balance(C.meera), before - 5000000);
  // age it 100 days and close early
  ctx.D().prepare('UPDATE nb_deposits SET opened_at = ? WHERE id = ?').run(new Date(Date.now() - 100 * 86400000).toISOString(), fd.id);
  const close = await m.post(`/netbanking/deposits/${fd.id}/close`, {});
  assert.strictEqual(close.status, 303);
  const expected = rates.maturityPaise(5000000, 525 + 50 - 100, 100);
  assert.strictEqual(ctx.balance(C.meera), before - 5000000 + expected);
  assert.strictEqual(ctx.D().prepare('SELECT status FROM nb_deposits WHERE id = ?').get(fd.id).status, 'CLOSED');
  assert.strictEqual((await m.post(`/netbanking/deposits/${fd.id}/close`, {})).status, 302, 'cannot close twice');
  assert.ok(L.verify(ctx.D()).ok);
  const tooSmall = await m.post('/netbanking/deposits/new', { accountId: acct.id, amount: '5000', days: '456' });
  assert.strictEqual(tooSmall.status, 400);
});

test('card block state is enforced', async () => {
  const a = await ctx.nb().login(C.ananya);
  const card = ctx.D().prepare("SELECT * FROM nb_cards WHERE customer_id = ? AND kind = 'DEBIT'").get(C.ananya);
  const get = () => ctx.D().prepare('SELECT * FROM nb_cards WHERE id = ?').get(card.id);
  assert.ok(ops.authorise(get(), 'POS', 100000).ok);
  await a.post(`/netbanking/cards/${card.id}/block`);
  assert.strictEqual(get().status, 'TEMP_BLOCKED');
  assert.deepStrictEqual(ops.authorise(get(), 'POS', 100000), { ok: false, reason: 'Temporarily blocked' });
  const ctl = await a.post(`/netbanking/cards/${card.id}/controls`, { atm_on: '1', pos_on: '1', online_on: '1', atm_limit: '1000', pos_limit: '1000', online_limit: '1000' });
  assert.strictEqual(ctl.status, 302);
  assert.strictEqual(get().atm_limit, card.atm_limit, 'controls locked while blocked');
  await a.post(`/netbanking/cards/${card.id}/unblock`);
  assert.strictEqual(get().status, 'ACTIVE');
  await a.post(`/netbanking/cards/${card.id}/controls`, { pos_on: '1', atm_limit: '5000', pos_limit: '20000', online_limit: '0' });
  assert.deepStrictEqual(ops.authorise(get(), 'ONLINE', 100).ok, false, 'online switched off');
  assert.strictEqual(ops.authorise(get(), 'POS', 2500000).ok, false, 'above POS limit');
  assert.strictEqual(ops.authorise(get(), 'POS', 1500000).ok, true);
  assert.strictEqual(ops.authorise(get(), 'POS', 100, { international: true }).ok, false);
  const over = await a.post(`/netbanking/cards/${card.id}/controls`, { atm_limit: '999999', pos_limit: '1', online_limit: '1' });
  assert.strictEqual(over.status, 302);
  assert.strictEqual(get().atm_limit, 500000, 'limit above cap refused');
  // permanent block needs confirmation and cannot be undone
  await a.post(`/netbanking/cards/${card.id}/hotlist`, {});
  assert.strictEqual(get().status, 'ACTIVE');
  await a.post(`/netbanking/cards/${card.id}/hotlist`, { confirm: 'yes' });
  assert.strictEqual(get().status, 'HOTLISTED');
  await a.post(`/netbanking/cards/${card.id}/unblock`);
  assert.strictEqual(get().status, 'HOTLISTED', 'lost/stolen card cannot be unblocked');
  assert.ok(ctx.D().prepare("SELECT 1 FROM nb_requests WHERE customer_id = ? AND type = 'CARD_REPLACEMENT'").get(C.ananya));
  assert.ok(ctx.D().prepare("SELECT pan_fp FROM nb_cards WHERE id = ?").get(card.id).pan_fp.length === 64, 'only a fingerprint of the card number is stored');
});

test('add a payee: name check, OTP activation, cooling period', async () => {
  const f = await ctx.nb().login(C.fatima);
  const target = ctx.account(C.ananya);
  const wrong = await f.post('/netbanking/payees', { kind: 'NEOM', nickname: 'Ana', name: 'Somebody Else', account: target.number, account2: target.number, ifsc: 'NEOM0000101' });
  assert.strictEqual(wrong.status, 400);
  assert.match(wrong.text, /could not verify/);
  const badIfsc = await f.post('/netbanking/payees', { kind: 'OTHER', nickname: 'X', name: 'Xavier', account: '123', account2: '123', ifsc: 'ABC123', bank: 'B' });
  assert.strictEqual(badIfsc.status, 400);
  assert.match(badIfsc.text, /value="Xavier"/, 'entered values are kept');
  const ok = await f.post('/netbanking/payees', { kind: 'NEOM', nickname: 'Ananya', name: 'Ananya I', account: target.number, account2: target.number, ifsc: 'NEOM0000101' });
  assert.strictEqual(ok.status, 303);
  const id = ok.location.split('/')[3];
  assert.strictEqual(ctx.D().prepare('SELECT status FROM nb_beneficiaries WHERE id = ?').get(id).status, 'PENDING');
  const notYet = await f.pay({ type: 'neom', fromAccountId: ctx.account(C.fatima).id, beneficiaryId: id, amount: '10' });
  assert.strictEqual(notYet.status, 400);
  await f.get(`/netbanking/payees/${id}/activate`);
  assert.strictEqual((await f.post(`/netbanking/payees/${id}/activate`, { code: '000000' })).status, 401);
  const act = await f.post(`/netbanking/payees/${id}/activate`, { code: ctx.otp(C.fatima) });
  assert.strictEqual(act.status, 303);
  const row = ctx.D().prepare('SELECT * FROM nb_beneficiaries WHERE id = ?').get(id);
  assert.strictEqual(row.status, 'ACTIVE');
  assert.ok(Date.parse(row.cooling_until) - Date.now() > 23 * 3600000);
  assert.ok(!row.account_enc.includes(target.number), 'payee account number encrypted at rest');
  assert.strictEqual((await f.post('/netbanking/payees', { kind: 'NEOM', nickname: 'Again', name: 'Ananya', account: target.number, account2: target.number, ifsc: 'NEOM0000101' })).status, 400, 'duplicate refused');
});

test('service requests: cheque book, stop cheque, contact update with OTP', async () => {
  const r = await ctx.nb().login(C.rohan);
  const acct = ctx.account(C.rohan);
  assert.strictEqual((await r.post('/netbanking/services/cheque-book', { accountId: acct.id, leaves: '50' })).status, 303);
  assert.strictEqual((await r.post('/netbanking/services/cheque-book', { accountId: acct.id, leaves: '50' })).status, 409, 'one open request per account');
  assert.strictEqual((await r.post('/netbanking/services/stop-cheque', { accountId: acct.id, from: '000123', to: '000125', reason: 'Lost' })).status, 303);
  assert.strictEqual((await r.post('/netbanking/services/stop-cheque', { accountId: acct.id, from: '12', reason: 'Lost' })).status, 400);
  const c = await r.post('/netbanking/services/contact', { mobile: '9876501234', email: 'rohan.new@gmail.com' });
  assert.strictEqual(c.status, 303);
  const token = c.location.split('/').pop();
  const before = ctx.D().prepare('SELECT mobile_enc FROM nb_customers WHERE id = ?').get(C.rohan).mobile_enc;
  assert.strictEqual((await r.post(`/netbanking/authorise/${token}`, { code: '111111' })).status, 401);
  assert.strictEqual(ctx.D().prepare('SELECT mobile_enc FROM nb_customers WHERE id = ?').get(C.rohan).mobile_enc, before, 'unchanged without OTP');
  assert.strictEqual((await r.post(`/netbanking/authorise/${token}`, { code: ctx.otp(C.rohan) })).location, '/netbanking/profile');
  const row = ctx.D().prepare('SELECT mobile_enc, email_enc FROM nb_customers WHERE id = ?').get(C.rohan);
  assert.strictEqual(u.open(row.mobile_enc), '9876501234');
  assert.ok(!row.mobile_enc.includes('9876501234'), 'mobile encrypted at rest');
  const prof = await r.get('/netbanking/profile');
  assert.match(prof.text, /\+91 XXXXX X1234/);
  assert.doesNotMatch(prof.text, /9876501234|CHTPM2291K/, 'PII masked in the UI');
  const aud = ctx.audits(`cust:${C.rohan}`).find((e) => e.action === 'nb.profile.contact_updated');
  assert.ok(aud && !aud.detail.includes('9876501234') && !aud.detail.includes('rohan.new'));
  const services = await r.get('/netbanking/services');
  assert.match(services.text, /Cheque book/);
  assert.match(services.text, /Stop payment: cheques 000123–000125/);
});

test('password change: current password, policy, no reuse, new password works', async () => {
  const k = await ctx.nb().login(C.kavya);
  const old = PW[C.kavya];
  assert.match((await k.post('/netbanking/profile/password', { current: 'Wrong@Pass99', next: 'Brand@New2026x', confirm: 'Brand@New2026x' })).text, /current password is incorrect/);
  assert.match((await k.post('/netbanking/profile/password', { current: old, next: 'short', confirm: 'short' })).text, /New password needs/);
  assert.match((await k.post('/netbanking/profile/password', { current: old, next: old, confirm: old })).text, /not used in your last 5/);
  const ok = await k.post('/netbanking/profile/password', { current: old, next: 'Brand@New2026x', confirm: 'Brand@New2026x' });
  assert.strictEqual(ok.location, '/netbanking/security');
  ctx.unlock(C.kavya);
  const fresh = ctx.nb();
  const oldTry = await fresh.post('/netbanking/login', { customerId: C.kavya, password: old });
  assert.strictEqual(oldTry.status, 401);
  await ctx.nb().login(C.kavya, 'Brand@New2026x');
  assert.ok(ctx.D().prepare("SELECT 1 FROM nb_notifications WHERE customer_id = ? AND title = 'Password changed'").get(C.kavya));
});

test('customer PII is encrypted at rest', () => {
  const rows = ctx.D().prepare('SELECT * FROM nb_customers').all();
  const { CUSTOMERS } = require('../lib/bank/seed');
  for (const r of rows) {
    const c = CUSTOMERS.find((x) => x.id === r.id);
    const raw = JSON.stringify(r);
    for (const v of [c.pan, c.email, c.address]) assert.ok(!raw.includes(v), `${r.id} stores PII in clear`);
    assert.strictEqual(u.open(r.pan_enc), c.pan);
    assert.match(r.password_hash, /^scrypt\$/);
  }
});
