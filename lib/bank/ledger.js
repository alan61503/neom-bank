'use strict';
/*
 * Double-entry ledger. Every movement of money is one journal (a reference) with
 * debit and credit legs that sum to the same amount. Customer accounts can never
 * go below zero: the debit is a guarded UPDATE (balance >= amount) and the table
 * has a CHECK constraint as a second line of defence. All functions take the raw
 * database handle so they work from the web app, the seed and worker threads.
 */
const { ValidationError } = require('../security');

class BankError extends ValidationError {
  constructor(message, code = 'REFUSED') { super(message); this.name = 'BankError'; this.code = code; }
}

const GL = {
  NEFT_OUT: ['GL-NEFT-OUTWARD', 'NEFT outward clearing'],
  IMPS_OUT: ['GL-IMPS-OUTWARD', 'IMPS outward settlement'],
  INWARD: ['GL-INWARD-CLEARING', 'Inward clearing (NEFT/IMPS/RTGS)'],
  UPI: ['GL-UPI-SETTLEMENT', 'UPI settlement'],
  CARD_SETTLE: ['GL-CARD-SETTLEMENT', 'Card network settlement'],
  CASH: ['GL-ATM-CASH', 'ATM and branch cash'],
  BILLPAY: ['GL-BILLPAY', 'Bill payments settlement'],
  CARDS: ['GL-CREDIT-CARDS', 'Credit card receivables'],
  FD: ['GL-TERM-DEPOSITS', 'Term deposit liabilities'],
  INTEREST: ['GL-INTEREST-PAID', 'Interest paid on deposits'],
  CHARGES: ['GL-FEE-INCOME', 'Fees and charges'],
  CHEQUE: ['GL-CTS-CLEARING', 'Cheque clearing'],
};

const glCache = new WeakMap();
/** Internal GL account id for a code (created on first use). */
function glId(d, key) {
  let m = glCache.get(d);
  if (!m) { m = new Map(); glCache.set(d, m); }
  if (m.has(key)) return m.get(key);
  const [number, product] = GL[key];
  let row = d.prepare('SELECT id FROM nb_accounts WHERE number = ?').get(number);
  if (!row) {
    d.prepare("INSERT INTO nb_accounts (customer_id, number, type, product, branch_ifsc, balance_paise, opened_at) VALUES (NULL, ?, 'GL', ?, 'NEOM0000001', 0, ?)")
      .run(number, product, new Date().toISOString());
    row = d.prepare('SELECT id FROM nb_accounts WHERE number = ?').get(number);
  }
  m.set(key, row.id);
  return row.id;
}

const inTx = new WeakSet();
/**
 * Run fn inside BEGIN IMMEDIATE ... COMMIT (write lock taken up front, so two
 * writers can never interleave a read-check-write). Rolls back on any error.
 */
function tx(d, fn) {
  if (inTx.has(d)) return fn();
  d.exec('BEGIN IMMEDIATE');
  inTx.add(d);
  try {
    const r = fn();
    d.exec('COMMIT');
    return r;
  } catch (e) {
    try { d.exec('ROLLBACK'); } catch { /* already rolled back */ }
    throw e;
  } finally {
    inTx.delete(d);
  }
}

/**
 * Post one balanced journal. legs: [{ accountId, dir: 'DR'|'CR', amount, channel, category, narration }]
 * Must be called inside tx(). Throws BankError('INSUFFICIENT_FUNDS') if a customer
 * account would go negative.
 */
function post(d, { ref, at = new Date().toISOString(), legs }) {
  let dr = 0; let cr = 0;
  for (const l of legs) {
    if (!Number.isSafeInteger(l.amount) || l.amount <= 0) throw new BankError('Invalid amount.');
    if (l.dir === 'DR') dr += l.amount; else if (l.dir === 'CR') cr += l.amount; else throw new BankError('Invalid leg.');
  }
  if (dr !== cr) throw new Error(`Unbalanced journal ${ref}: DR ${dr} != CR ${cr}`);
  const debit = d.prepare("UPDATE nb_accounts SET balance_paise = balance_paise - ? WHERE id = ? AND (type = 'GL' OR (status = 'ACTIVE' AND balance_paise >= ?))");
  const credit = d.prepare('UPDATE nb_accounts SET balance_paise = balance_paise + ? WHERE id = ?');
  const bal = d.prepare('SELECT balance_paise FROM nb_accounts WHERE id = ?');
  const ins = d.prepare(`INSERT INTO nb_txns (account_id, ref, posted_at, dir, amount_paise, balance_after, channel, category, narration)
    VALUES (?,?,?,?,?,?,?,?,?)`);
  // Debits first, so a failed funds check aborts before anything is credited.
  for (const l of [...legs.filter((x) => x.dir === 'DR'), ...legs.filter((x) => x.dir === 'CR')]) {
    const info = l.dir === 'DR' ? debit.run(l.amount, l.accountId, l.amount) : credit.run(l.amount, l.accountId);
    if (info.changes !== 1) throw new BankError('Insufficient available balance for this transaction.', 'INSUFFICIENT_FUNDS');
    const b = bal.get(l.accountId).balance_paise;
    ins.run(l.accountId, ref, at, l.dir, l.amount, b, l.channel, l.category || 'Other', String(l.narration).slice(0, 120));
  }
}

/** Sum of every journal's legs must be zero and the ledger must replay to each account's balance. */
function verify(d) {
  const unbalanced = d.prepare(`SELECT ref FROM nb_txns GROUP BY ref
    HAVING SUM(CASE WHEN dir='DR' THEN amount_paise ELSE 0 END) != SUM(CASE WHEN dir='CR' THEN amount_paise ELSE 0 END)`).all();
  const drift = d.prepare(`SELECT a.id, a.balance_paise,
      COALESCE((SELECT SUM(CASE WHEN dir='CR' THEN amount_paise ELSE -amount_paise END) FROM nb_txns t WHERE t.account_id = a.id), 0) AS replay
    FROM nb_accounts a`).all().filter((r) => r.replay !== r.balance_paise);
  const total = d.prepare('SELECT COALESCE(SUM(balance_paise),0) AS s FROM nb_accounts').get().s;
  const negatives = d.prepare("SELECT COUNT(*) AS c FROM nb_accounts WHERE type != 'GL' AND balance_paise < 0").get().c;
  return { ok: !unbalanced.length && !drift.length && total === 0 && !negatives, unbalanced, drift, total, negatives };
}

module.exports = { BankError, GL, glId, tx, post, verify };
