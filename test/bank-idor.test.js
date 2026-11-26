'use strict';
// Authorisation: every object is scoped to the signed-in customer. Another customer's
// account, statement, card, deposit, payee, biller or receipt is a 404, nothing changes,
// and the attempt is written to the audit log.
const { test, before, after } = require('node:test');
const assert = require('node:assert');
const { setupBank, C } = require('./bank-helpers');

const ctx = setupBank('idor');
let me; let victim;
before(async () => {
  await ctx.start();
  ctx.enrol(C.ananya);
  me = await ctx.nb().login(C.ananya);
  const D = ctx.D();
  victim = {
    account: ctx.account(C.vikram, 'CURRENT'),
    card: D.prepare("SELECT * FROM nb_cards WHERE customer_id = ? AND kind = 'CREDIT'").get(C.vikram),
    fd: D.prepare('SELECT * FROM nb_deposits WHERE customer_id = ?').get(C.vikram),
    payee: D.prepare('SELECT * FROM nb_beneficiaries WHERE customer_id = ?').get(C.vikram),
    biller: D.prepare('SELECT * FROM nb_billers WHERE customer_id = ?').get(C.vikram),
  };
});
after(() => ctx.stop());

test('reading another customer\'s objects returns 404', async () => {
  const urls = [
    `/netbanking/accounts/${victim.account.id}`,
    `/netbanking/accounts/${victim.account.id}/statement.csv`,
    `/netbanking/cards/${victim.card.id}`,
    `/netbanking/cards/${victim.card.id}/pay`,
    `/netbanking/deposits/${victim.fd.id}`,
    `/netbanking/payees/${victim.payee.id}/activate`,
    `/netbanking/bills/${victim.biller.id}/pay`,
    `/netbanking/accounts/${ctx.D().prepare("SELECT id FROM nb_accounts WHERE type = 'GL' LIMIT 1").get().id}`, // internal GL account
  ];
  for (const u of urls) {
    const r = await me.get(u);
    assert.strictEqual(r.status, 404, u);
    assert.doesNotMatch(r.text, /Rathore|RATHORE/, `${u} leaks data`);
  }
});

test('changing another customer\'s objects returns 404 and changes nothing', async () => {
  const D = ctx.D();
  const balBefore = victim.account.balance_paise;
  const mine = ctx.account(C.ananya);
  const posts = [
    [`/netbanking/cards/${victim.card.id}/block`, {}],
    [`/netbanking/cards/${victim.card.id}/hotlist`, { confirm: 'yes' }],
    [`/netbanking/cards/${victim.card.id}/controls`, { atm_limit: '0', pos_limit: '0', online_limit: '0' }],
    [`/netbanking/deposits/${victim.fd.id}/close`, {}],
    [`/netbanking/payees/${victim.payee.id}/delete`, {}],
    [`/netbanking/bills/${victim.biller.id}/delete`, {}],
    ['/netbanking/pay', { type: 'neom', fromAccountId: victim.account.id, beneficiaryId: D.prepare('SELECT id FROM nb_beneficiaries WHERE customer_id = ?').get(C.ananya).id, amount: '100' }],
    ['/netbanking/pay', { type: 'own', fromAccountId: mine.id, toAccountId: victim.account.id, amount: '100' }],
    ['/netbanking/pay', { type: 'neom', fromAccountId: mine.id, beneficiaryId: victim.payee.id, amount: '100' }],
    [`/netbanking/services/cheque-book`, { accountId: victim.account.id, leaves: '25' }],
    [`/netbanking/deposits/new`, { accountId: victim.account.id, amount: '20000', days: '365' }],
  ];
  for (const [u, form] of posts) {
    const r = await me.post(u, form);
    assert.strictEqual(r.status, 404, `${u} ${JSON.stringify(form)}`);
  }
  assert.strictEqual(ctx.balance(C.vikram, 'CURRENT'), balBefore);
  assert.strictEqual(D.prepare('SELECT status FROM nb_cards WHERE id = ?').get(victim.card.id).status, 'ACTIVE');
  assert.strictEqual(D.prepare('SELECT status FROM nb_deposits WHERE id = ?').get(victim.fd.id).status, 'ACTIVE');
  assert.strictEqual(D.prepare('SELECT status FROM nb_beneficiaries WHERE id = ?').get(victim.payee.id).status, 'ACTIVE');
  assert.strictEqual(ctx.balance(C.ananya), mine.balance_paise);
});

test('another customer\'s receipt is a 404', async () => {
  ctx.enrol(C.vikram);
  const v = await ctx.nb().login(C.vikram);
  const pid = ctx.D().prepare("SELECT id FROM nb_beneficiaries WHERE customer_id = ? AND kind = 'NEOM'").get(C.vikram).id;
  const r = await v.pay({ type: 'neom', fromAccountId: victim.account.id, beneficiaryId: pid, amount: '250' });
  assert.strictEqual(r.status, 303);
  assert.strictEqual((await v.get(r.location)).status, 200);
  assert.strictEqual((await me.get(r.location)).status, 404);
});

test('blocked attempts are audited against the signed-in customer', () => {
  const n = ctx.audits(`cust:${C.ananya}`).filter((e) => e.action === 'nb.authz.not_found').length;
  assert.ok(n >= 15, `expected audited 404s, got ${n}`);
});

test('signed-out visitors are sent to login for every net banking page', async () => {
  const anon = ctx.nb();
  for (const u of ['/netbanking/dashboard', `/netbanking/accounts/${victim.account.id}`, '/netbanking/cards', '/netbanking/pay', '/netbanking/profile']) {
    const r = await anon.get(u);
    assert.strictEqual(r.status, 302, u);
    assert.strictEqual(r.location, '/netbanking/login');
  }
  const nf = await anon.get('/netbanking/no-such-page');
  assert.strictEqual(nf.status, 404);
  assert.match(nf.text, /Neom Bank/);
});
