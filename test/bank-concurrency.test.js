'use strict';
// Atomicity under real concurrency: several worker threads, each with its own SQLite
// connection to the same database file, race to spend the same balance. BEGIN IMMEDIATE
// plus the guarded debit must let through exactly what the balance allows, never go
// negative, and keep the double-entry ledger balanced.
const { test, before, after } = require('node:test');
const assert = require('node:assert');
const path = require('node:path');
const { Worker } = require('node:worker_threads');
const L = require('../lib/bank/ledger');
const { setupBank, C } = require('./bank-helpers');

const ctx = setupBank('concurrency');
before(() => ctx.start());
after(() => ctx.stop());

const WORKER = `
const { workerData, parentPort } = require('node:worker_threads');
const { DatabaseSync } = require('node:sqlite');
const ops = require(workerData.ops);
const d = new DatabaseSync(workerData.file);
d.exec('PRAGMA busy_timeout = 20000');
const out = { ok: 0, refused: 0, other: [] };
for (let i = 0; i < workerData.n; i++) {
  try {
    ops.execute(d, workerData.cid, { kind: 'NEOM', fromAccountId: workerData.from, beneficiaryId: workerData.ben, amount: workerData.amount, remarks: 'race' }, 'w' + workerData.w + '-' + i);
    out.ok++;
  } catch (e) {
    if (e.code === 'INSUFFICIENT_FUNDS') out.refused++; else out.other.push(String(e.message));
  }
}
d.close();
parentPort.postMessage(out);
`;

test('concurrent transfers never overdraw and never lose money', async () => {
  ctx.setBalance(C.ananya, 1000000); // ₹10,000
  const from = ctx.account(C.ananya);
  const ben = ctx.payee(C.ananya, C.rohan);
  const rohanBefore = ctx.balance(C.rohan);
  const totalBefore = ctx.D().prepare('SELECT SUM(balance_paise) AS s FROM nb_accounts').get().s;
  const workers = 4; const n = 10; const amount = 50000; // 40 x ₹500 requested = ₹20,000
  const results = await Promise.all(Array.from({ length: workers }, (_, w) => new Promise((resolve, reject) => {
    const wk = new Worker(WORKER, { eval: true, workerData: { file: ctx.file, ops: path.join(__dirname, '..', 'lib', 'bank', 'ops.js'), cid: C.ananya, from: from.id, ben, amount, n, w } });
    wk.once('message', resolve);
    wk.once('error', reject);
  })));
  const ok = results.reduce((s, r) => s + r.ok, 0);
  const refused = results.reduce((s, r) => s + r.refused, 0);
  assert.deepStrictEqual(results.flatMap((r) => r.other), [], 'no unexpected errors (e.g. database locked)');
  assert.strictEqual(ok, 20, 'exactly the affordable number succeeded');
  assert.strictEqual(refused, 20);
  assert.strictEqual(ctx.balance(C.ananya), 0);
  assert.strictEqual(ctx.balance(C.rohan), rohanBefore + ok * amount);
  assert.strictEqual(ctx.D().prepare('SELECT SUM(balance_paise) AS s FROM nb_accounts').get().s, totalBefore, 'money is conserved');
  const v = L.verify(ctx.D());
  assert.ok(v.ok, JSON.stringify(v));
  assert.strictEqual(ctx.D().prepare("SELECT COUNT(*) AS n FROM nb_payments WHERE remarks = 'race'").get().n, ok);
});

test('the database itself refuses a negative customer balance', () => {
  const a = ctx.account(C.rohan);
  assert.throws(() => ctx.D().prepare('UPDATE nb_accounts SET balance_paise = -1 WHERE id = ?').run(a.id), /CHECK constraint failed/);
});

test('a failed leg rolls back the whole journal', () => {
  const D = ctx.D();
  const a = ctx.account(C.rohan);
  const before = a.balance_paise;
  assert.throws(() => L.tx(D, () => {
    L.post(D, { ref: 'T1', legs: [
      { accountId: a.id, dir: 'DR', amount: 100, channel: 'T', narration: 'x' },
      { accountId: L.glId(D, 'INWARD'), dir: 'CR', amount: 100, channel: 'T', narration: 'x' }] });
    throw new Error('crash after posting');
  }), /crash/);
  assert.strictEqual(ctx.balance(C.rohan), before);
  assert.strictEqual(D.prepare("SELECT COUNT(*) AS n FROM nb_txns WHERE ref = 'T1'").get().n, 0);
  assert.throws(() => L.tx(D, () => L.post(D, { ref: 'T2', legs: [{ accountId: a.id, dir: 'DR', amount: 100, channel: 'T', narration: 'x' }] })), /Unbalanced/);
});
