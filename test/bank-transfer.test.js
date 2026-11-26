'use strict';
// Payments: intra-bank, own account, NEFT, bills, credit card; funds, limits, cooling
// period, OTP step-up, idempotency, CSRF, double-entry ledger, audit hygiene.
const { test, before, after } = require('node:test');
const assert = require('node:assert');
const L = require('../lib/bank/ledger');
const { setupBank, C } = require('./bank-helpers');

const ctx = setupBank('transfer');
before(async () => {
  await ctx.start();
  for (const id of Object.values(C)) ctx.enrol(id);
});
after(() => ctx.stop());

const payeeOf = (owner, kind = 'NEOM') => ctx.D().prepare("SELECT id FROM nb_beneficiaries WHERE customer_id = ? AND kind = ? AND status = 'ACTIVE' ORDER BY id LIMIT 1").get(owner, kind).id;

test('Neom-to-Neom transfer moves money on both sides, with receipt, alerts and a balanced ledger', async () => {
  const a = await ctx.nb().login(C.ananya);
  const from = ctx.account(C.ananya);
  const fromBefore = from.balance_paise;
  const toBefore = ctx.balance(C.rohan);
  const r = await a.pay({ type: 'neom', fromAccountId: from.id, beneficiaryId: payeeOf(C.ananya), amount: '2,500.50', remarks: 'Dinner' });
  assert.strictEqual(r.status, 303, r.text);
  assert.match(r.location, /^\/netbanking\/receipt\/NB\d{12}$/);
  assert.strictEqual(ctx.balance(C.ananya), fromBefore - 250050);
  assert.strictEqual(ctx.balance(C.rohan), toBefore + 250050);
  const receipt = await a.get(r.location);
  assert.match(receipt.text, /Payment successful/);
  assert.match(receipt.text, /₹2,500\.50/);
  const ref = r.location.split('/').pop();
  const legs = ctx.D().prepare('SELECT dir, amount_paise FROM nb_txns WHERE ref = ?').all(ref);
  assert.deepStrictEqual(legs.map((x) => x.dir).sort(), ['CR', 'DR']);
  assert.ok(L.verify(ctx.D()).ok, 'ledger balanced and replays to balances');
  // recipient sees the credit
  const b = await ctx.nb().login(C.rohan);
  const st = await b.get(`/netbanking/accounts/${ctx.account(C.rohan).id}`);
  assert.match(st.text, /Ananya Iyer\/Dinner/);
  assert.ok(ctx.D().prepare("SELECT 1 FROM nb_notifications WHERE customer_id = ? AND title LIKE '%credited'").get(C.rohan));
  // audit: payer and payee, masked only
  const aud = ctx.audits(`cust:${C.ananya}`).find((e) => e.action === 'nb.transfer.intra');
  assert.ok(aud);
  assert.ok(!aud.detail.includes(from.number) && !aud.detail.includes(ctx.account(C.rohan).number), 'no full account numbers in audit');
  assert.ok(ctx.audits(`cust:${C.rohan}`).some((e) => e.action === 'nb.transfer.intra_credit'));
});

test('own-account and NEFT transfers', async () => {
  const k = await ctx.nb().login(C.kavya);
  const sb = ctx.account(C.kavya, 'SAVINGS');
  const ca = ctx.account(C.kavya, 'CURRENT');
  const r = await k.pay({ type: 'own', fromAccountId: ca.id, toAccountId: sb.id, amount: '10000' });
  assert.strictEqual(r.status, 303);
  assert.strictEqual(ctx.balance(C.kavya, 'CURRENT'), ca.balance_paise - 1000000);
  assert.strictEqual(ctx.balance(C.kavya, 'SAVINGS'), sb.balance_paise + 1000000);

  const a = await ctx.nb().login(C.ananya);
  const n = await a.pay({ type: 'other', mode: 'NEFT', fromAccountId: ctx.account(C.ananya).id, beneficiaryId: payeeOf(C.ananya, 'OTHER'), amount: '1500' });
  assert.strictEqual(n.status, 303);
  const p = ctx.D().prepare('SELECT * FROM nb_payments WHERE ref = ?').get(n.location.split('/').pop());
  assert.strictEqual(p.status, 'ACCEPTED');
  assert.match(p.utr, /^NEOMN\d{13}$/);
  assert.match((await a.get(n.location)).text, /Transfer accepted/);
  assert.ok(L.verify(ctx.D()).ok);
});

test('insufficient funds, per-transaction limit and daily limit are enforced server-side', async () => {
  const f = await ctx.nb().login(C.fatima);
  const acct = ctx.account(C.fatima);
  const before = acct.balance_paise;
  const tooMuch = await f.pay({ type: 'neom', fromAccountId: acct.id, beneficiaryId: payeeOf(C.fatima), amount: String(before / 100 + 1) });
  assert.strictEqual(tooMuch.status, 400);
  assert.match(tooMuch.text, /Insufficient available balance/);
  assert.match(tooMuch.text, new RegExp(`value="${before / 100 + 1}"`), 'form keeps entered value');
  assert.strictEqual(ctx.balance(C.fatima), before);

  ctx.setBalance(C.fatima, 100000000); // ₹10 lakh
  const perTxn = await f.pay({ type: 'neom', fromAccountId: acct.id, beneficiaryId: payeeOf(C.fatima), amount: '200000.01' });
  assert.strictEqual(perTxn.status, 400);
  assert.match(perTxn.text, /per-transaction limit/);
  for (let i = 0; i < 2; i++) {
    const ok = await f.pay({ type: 'neom', fromAccountId: acct.id, beneficiaryId: payeeOf(C.fatima), amount: '200000' });
    assert.strictEqual(ok.status, 303);
  }
  const daily = await f.pay({ type: 'neom', fromAccountId: acct.id, beneficiaryId: payeeOf(C.fatima), amount: '100000.01' });
  assert.strictEqual(daily.status, 400);
  assert.match(daily.text, /daily transfer limit/);
  assert.strictEqual(ctx.balance(C.fatima), 100000000 - 40000000);
  const bad = await f.pay({ type: 'neom', fromAccountId: acct.id, beneficiaryId: payeeOf(C.fatima), amount: '12.345' });
  assert.strictEqual(bad.status, 400);
  const neg = await f.pay({ type: 'neom', fromAccountId: acct.id, beneficiaryId: payeeOf(C.fatima), amount: '-50' });
  assert.strictEqual(neg.status, 400);
});

test('new payee cooling period caps the amount in the first 24 hours', async () => {
  const pid = ctx.payee(C.arjun, C.meera, { cooling: true });
  const a = await ctx.nb().login(C.arjun);
  const acct = ctx.account(C.arjun);
  const over = await a.pay({ type: 'neom', fromAccountId: acct.id, beneficiaryId: pid, amount: '30000' });
  assert.strictEqual(over.status, 400);
  assert.match(over.text, /New payee/);
  assert.strictEqual((await a.pay({ type: 'neom', fromAccountId: acct.id, beneficiaryId: pid, amount: '20000' })).status, 303);
  const rest = await a.pay({ type: 'neom', fromAccountId: acct.id, beneficiaryId: pid, amount: '5000.01' });
  assert.strictEqual(rest.status, 400);
  assert.match(rest.text, /Remaining for this payee: ₹5,000\.00/);
});

test('idempotency: replaying or double-submitting an authorisation pays once', async () => {
  const a = await ctx.nb().login(C.ananya);
  const acct = ctx.account(C.ananya);
  const before = acct.balance_paise;
  const r = await a.post('/netbanking/pay', { type: 'neom', fromAccountId: acct.id, beneficiaryId: payeeOf(C.ananya), amount: '777' });
  const token = r.location.split('/').pop();
  const code = ctx.otp(C.ananya);
  const [x, y] = await Promise.all([a.post(`/netbanking/authorise/${token}`, { code }), a.post(`/netbanking/authorise/${token}`, { code })]);
  assert.strictEqual(x.status, 303);
  assert.strictEqual(y.status, 303);
  assert.strictEqual(x.location, y.location, 'both submissions land on the same receipt');
  const again = await a.post(`/netbanking/authorise/${token}`, { code: ctx.otp(C.ananya) });
  assert.strictEqual(again.location, x.location);
  assert.strictEqual(ctx.balance(C.ananya), before - 77700, 'debited exactly once');
  assert.strictEqual(ctx.D().prepare('SELECT COUNT(*) AS n FROM nb_payments WHERE idem_key = ?').get(token).n, 1);
});

test('wrong or reused code is refused; three strikes cancel the request', async () => {
  const a = await ctx.nb().login(C.ananya);
  const acct = ctx.account(C.ananya);
  const before = ctx.balance(C.ananya);
  const r = await a.post('/netbanking/pay', { type: 'neom', fromAccountId: acct.id, beneficiaryId: payeeOf(C.ananya), amount: '100' });
  const token = r.location.split('/').pop();
  assert.match((await a.get(`/netbanking/review/${token}`)).text, /₹100\.00/);
  for (let i = 0; i < 2; i++) assert.strictEqual((await a.post(`/netbanking/authorise/${token}`, { code: '123456' })).status, 401);
  const third = await a.post(`/netbanking/authorise/${token}`, { code: '654321' });
  assert.strictEqual(third.location, '/netbanking/dashboard');
  assert.strictEqual((await a.post(`/netbanking/authorise/${token}`, { code: ctx.otp(C.ananya) })).location, '/netbanking/dashboard', 'cancelled request cannot be revived');
  assert.strictEqual(ctx.balance(C.ananya), before);
});

test('CSRF: a forged transfer without the token is refused with 403', async () => {
  const a = await ctx.nb().login(C.ananya);
  const before = ctx.balance(C.ananya);
  const r = await a.post('/netbanking/pay', { type: 'neom', fromAccountId: ctx.account(C.ananya).id, beneficiaryId: payeeOf(C.ananya), amount: '500' }, { csrf: false });
  assert.strictEqual(r.status, 403);
  const r2 = await a.post('/netbanking/authorise/anything', { code: '000000', _csrf: 'f'.repeat(64) }, { csrf: false });
  assert.strictEqual(r2.status, 403);
  assert.strictEqual(ctx.balance(C.ananya), before);
});

test('bill payment and credit card payment', async () => {
  const a = await ctx.nb().login(C.ananya);
  const acct = ctx.account(C.ananya);
  const biller = ctx.D().prepare("SELECT * FROM nb_billers WHERE customer_id = ? AND due_paise > 0 LIMIT 1").get(C.ananya);
  const before = ctx.balance(C.ananya);
  const r = await a.post(`/netbanking/bills/${biller.id}/pay`, { fromAccountId: acct.id, choice: 'due' });
  assert.strictEqual(r.status, 303);
  const done = await a.post(`/netbanking/authorise/${r.location.split('/').pop()}`, { code: ctx.otp(C.ananya) });
  assert.match(done.location, /receipt/);
  assert.strictEqual(ctx.balance(C.ananya), before - biller.due_paise);
  assert.strictEqual(ctx.D().prepare('SELECT due_paise FROM nb_billers WHERE id = ?').get(biller.id).due_paise, 0);

  const card = ctx.D().prepare("SELECT * FROM nb_cards WHERE customer_id = ? AND kind = 'CREDIT'").get(C.ananya);
  const r2 = await a.post(`/netbanking/cards/${card.id}/pay`, { fromAccountId: acct.id, choice: 'other', amount: '1000' });
  await a.post(`/netbanking/authorise/${r2.location.split('/').pop()}`, { code: ctx.otp(C.ananya) });
  assert.strictEqual(ctx.D().prepare('SELECT outstanding FROM nb_cards WHERE id = ?').get(card.id).outstanding, card.outstanding - 100000);
  assert.ok(L.verify(ctx.D()).ok);
});
