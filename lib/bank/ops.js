'use strict';
/*
 * Banking operations: payments (own / Neom / NEFT / IMPS / bills / credit card),
 * fixed deposits and card controls. Each money movement runs in one
 * BEGIN IMMEDIATE transaction: ownership, limits, idempotency, the ledger
 * journal and the payment record either all commit or none do.
 */
const u = require('./util');
const rates = require('./rates');
const { BankError, glId, tx, post } = require('./ledger');

const LIMITS = {
  perTxn: { OWN: 100000000000, NEOM: 20000000, NEFT: 20000000, IMPS: 10000000, BILL: 10000000 }, // paise
  coolingCap: 2500000,                                                     // ₹25,000 to a new payee
  coolingHours: () => Number(process.env.NB_COOLING_HOURS || 24),
  largeAlert: 5000000,                                                     // ₹50,000
};
const THIRD_PARTY = ['NEOM', 'NEFT', 'IMPS'];
const KIND_LABEL = { OWN: 'Own account transfer', NEOM: 'Neom Bank transfer', NEFT: 'NEFT', IMPS: 'IMPS', BILL: 'Bill payment', CARD: 'Credit card payment' };
const STATUS_LABEL = { SUCCESS: 'Successful', ACCEPTED: 'Accepted for clearing', FAILED: 'Failed' };
const BILL_CATEGORY = { Electricity: 'Bills & utilities', 'Mobile postpaid': 'Bills & utilities', Broadband: 'Bills & utilities', 'Credit card': 'Card payments', 'Piped gas': 'Bills & utilities', Water: 'Bills & utilities' };

const now = () => new Date().toISOString();

function notify(d, customerId, kind, title, body, at = now()) {
  d.prepare('INSERT INTO nb_notifications (customer_id, at, kind, title, body) VALUES (?,?,?,?,?)').run(customerId, at, kind, title, body);
}

function ownAccount(d, customerId, id) {
  const a = d.prepare("SELECT * FROM nb_accounts WHERE id = ? AND customer_id = ? AND type != 'GL'").get(Number(id) || 0, customerId);
  if (!a) throw new BankError('Account not found.', 'NOT_FOUND');
  return a;
}

function utr(kind) {
  const t = new Date(Date.now() + u.IST_MS);
  const yy = String(t.getUTCFullYear()).slice(2);
  const doy = String(Math.floor((t - Date.UTC(t.getUTCFullYear(), 0, 0)) / 86400000)).padStart(3, '0');
  return kind === 'NEFT' ? u.ref(`NEOMN${yy}${doy}`, 8) : u.ref(`${yy.slice(1)}${doy}`, 8);
}

function spentToday(d, customerId) {
  return d.prepare(`SELECT COALESCE(SUM(amount_paise),0) AS s FROM nb_payments
    WHERE customer_id = ? AND kind IN ('NEOM','NEFT','IMPS') AND status != 'FAILED' AND created_at >= ?`).get(customerId, u.istDayStart()).s;
}
function spentToBeneficiarySince(d, benId, since) {
  return d.prepare("SELECT COALESCE(SUM(amount_paise),0) AS s FROM nb_payments WHERE beneficiary_id = ? AND status != 'FAILED' AND created_at >= ?")
    .get(benId, since).s;
}

/** Limits that apply to a payment, for display on the form and enforcement here. */
function headroom(d, customer, ben = null) {
  const daily = customer.daily_limit_paise - spentToday(d, customer.id);
  let cooling = null;
  if (ben && ben.cooling_until && Date.parse(ben.cooling_until) > Date.now()) {
    cooling = { until: ben.cooling_until, left: Math.max(0, LIMITS.coolingCap - spentToBeneficiarySince(d, ben.id, ben.activated_at)) };
  }
  return { daily: Math.max(0, daily), dailyLimit: customer.daily_limit_paise, cooling };
}

/**
 * Validate a payment request without executing it (used by the review screen)
 * and return what will happen. Throws BankError with a customer-facing message.
 */
function prepare(d, customerId, p) {
  const customer = d.prepare('SELECT * FROM nb_customers WHERE id = ?').get(customerId);
  const from = ownAccount(d, customerId, p.fromAccountId);
  if (from.status !== 'ACTIVE') throw new BankError('This account cannot be debited. Please contact your branch.');
  const amount = p.amount;
  if (!Number.isSafeInteger(amount) || amount < 100) throw new BankError('Minimum amount is ₹1.00.');
  const max = LIMITS.perTxn[p.kind];
  if (max && amount > max) throw new BankError(`The per-transaction limit for ${KIND_LABEL[p.kind]} is ${u.inr(max, { decimals: 0 })}.`, 'LIMIT');
  const out = { kind: p.kind, from, amount, remarks: p.remarks || '', customer };

  if (p.kind === 'OWN') {
    const to = ownAccount(d, customerId, p.toAccountId);
    if (to.id === from.id) throw new BankError('Choose two different accounts.');
    if (to.status !== 'ACTIVE') throw new BankError('The destination account is not active.');
    Object.assign(out, { to, payeeName: customer.name, payeeDetail: `${to.product} · ${u.maskAccount(to.number)}` });
  } else if (THIRD_PARTY.includes(p.kind)) {
    const ben = d.prepare("SELECT * FROM nb_beneficiaries WHERE id = ? AND customer_id = ? AND status != 'DELETED'").get(Number(p.beneficiaryId) || 0, customerId);
    if (!ben) throw new BankError('Payee not found.', 'NOT_FOUND');
    if (ben.status !== 'ACTIVE') throw new BankError('This payee is not active yet. Activate it with a one-time code first.');
    if ((p.kind === 'NEOM') !== (ben.kind === 'NEOM')) throw new BankError(p.kind === 'NEOM' ? 'This payee is not a Neom Bank account.' : 'Neom Bank payees are paid instantly through Neom Bank transfer.');
    const h = headroom(d, customer, ben);
    if (amount > h.daily) throw new BankError(`This exceeds your remaining daily transfer limit of ${u.inr(h.daily)} (limit ${u.inr(h.dailyLimit, { decimals: 0 })} per day).`, 'DAILY_LIMIT');
    if (h.cooling && amount > h.cooling.left) {
      throw new BankError(`New payee: up to ${u.inr(LIMITS.coolingCap, { decimals: 0 })} can be sent in the first ${LIMITS.coolingHours()} hours. Remaining for this payee: ${u.inr(h.cooling.left)}.`, 'COOLING');
    }
    let to = null;
    if (ben.kind === 'NEOM') {
      to = d.prepare("SELECT * FROM nb_accounts WHERE id = ? AND type != 'GL'").get(ben.target_account_id);
      if (!to || to.status !== 'ACTIVE') throw new BankError('The payee account cannot accept credits. Please contact the payee.');
      if (to.id === from.id) throw new BankError('Choose a different debit account.');
    }
    Object.assign(out, { ben, to, payeeName: ben.name, payeeDetail: `${ben.bank_name} · ${u.maskAccount(ben.account_last4)} · ${ben.ifsc}` });
  } else if (p.kind === 'BILL') {
    const biller = d.prepare("SELECT * FROM nb_billers WHERE id = ? AND customer_id = ? AND status = 'ACTIVE'").get(Number(p.billerId) || 0, customerId);
    if (!biller) throw new BankError('Biller not found.', 'NOT_FOUND');
    Object.assign(out, { biller, payeeName: biller.provider, payeeDetail: `${biller.category} · ${biller.consumer_mask}` });
  } else if (p.kind === 'CARD') {
    const card = d.prepare("SELECT * FROM nb_cards WHERE id = ? AND customer_id = ? AND kind = 'CREDIT'").get(Number(p.cardId) || 0, customerId);
    if (!card) throw new BankError('Card not found.', 'NOT_FOUND');
    if (card.outstanding <= 0) throw new BankError('There is no outstanding amount on this card.');
    if (amount > card.outstanding) throw new BankError(`You can pay up to the total outstanding of ${u.inr(card.outstanding)}.`);
    Object.assign(out, { card, payeeName: card.product, payeeDetail: u.maskCard(card.last4) });
  } else {
    throw new BankError('Unknown payment type.');
  }
  if (amount > from.balance_paise) throw new BankError(`Insufficient available balance. Available: ${u.inr(from.balance_paise)}.`, 'INSUFFICIENT_FUNDS');
  return out;
}

/**
 * Execute an authorised payment exactly once. A repeated idemKey returns the
 * original payment (duplicate: true) without moving money again.
 */
function execute(d, customerId, p, idemKey) {
  return tx(d, () => {
    const dup = d.prepare('SELECT * FROM nb_payments WHERE idem_key = ?').get(idemKey);
    if (dup) {
      if (dup.customer_id !== customerId) throw new BankError('Request not found.', 'NOT_FOUND');
      return { payment: dup, duplicate: true };
    }
    const x = prepare(d, customerId, p); // re-checked inside the write lock
    const at = now();
    const ref = u.ref('NB', 12);
    const rem = x.remarks ? `/${x.remarks}` : '';
    const legs = [];
    let status = 'SUCCESS';
    let utrNo = null;
    const payer = x.customer.name;
    if (p.kind === 'OWN') {
      legs.push({ accountId: x.from.id, dir: 'DR', amount: x.amount, channel: 'IFT', category: 'Self transfer', narration: `IFT/${ref}/To ${u.maskAccount(x.to.number)}${rem}` });
      legs.push({ accountId: x.to.id, dir: 'CR', amount: x.amount, channel: 'IFT', category: 'Self transfer', narration: `IFT/${ref}/From ${u.maskAccount(x.from.number)}${rem}` });
    } else if (p.kind === 'NEOM') {
      legs.push({ accountId: x.from.id, dir: 'DR', amount: x.amount, channel: 'IFT', category: 'Transfers', narration: `IFT/${ref}/${x.ben.name}${rem}` });
      legs.push({ accountId: x.to.id, dir: 'CR', amount: x.amount, channel: 'IFT', category: 'Transfers in', narration: `IFT/${ref}/${payer}${rem}` });
    } else if (p.kind === 'NEFT' || p.kind === 'IMPS') {
      utrNo = utr(p.kind);
      status = 'ACCEPTED';
      legs.push({ accountId: x.from.id, dir: 'DR', amount: x.amount, channel: p.kind, category: 'Transfers', narration: `${p.kind}/${utrNo}/${x.ben.name}/${x.ben.ifsc.slice(0, 4)}${rem}` });
      legs.push({ accountId: glId(d, p.kind === 'NEFT' ? 'NEFT_OUT' : 'IMPS_OUT'), dir: 'CR', amount: x.amount, channel: p.kind, category: 'Settlement', narration: `${p.kind}/${utrNo}/${x.customer.id}` });
    } else if (p.kind === 'BILL') {
      legs.push({ accountId: x.from.id, dir: 'DR', amount: x.amount, channel: 'BILLPAY', category: BILL_CATEGORY[x.biller.category] || 'Bills & utilities', narration: `BILLPAY/${ref}/${x.biller.provider}/${x.biller.consumer_mask}` });
      legs.push({ accountId: glId(d, 'BILLPAY'), dir: 'CR', amount: x.amount, channel: 'BILLPAY', category: 'Settlement', narration: `BILLPAY/${ref}` });
      d.prepare('UPDATE nb_billers SET due_paise = MAX(0, due_paise - ?) WHERE id = ?').run(x.amount, x.biller.id);
    } else if (p.kind === 'CARD') {
      legs.push({ accountId: x.from.id, dir: 'DR', amount: x.amount, channel: 'CARDPAY', category: 'Card payments', narration: `CC PAYMENT/${ref}/${u.maskAccount(x.card.last4)}` });
      legs.push({ accountId: glId(d, 'CARDS'), dir: 'CR', amount: x.amount, channel: 'CARDPAY', category: 'Settlement', narration: `CC PAYMENT/${ref}` });
      d.prepare(`UPDATE nb_cards SET outstanding = outstanding - ?, stmt_balance = MAX(0, stmt_balance - ?),
        min_due = MAX(0, min_due - ?) WHERE id = ?`).run(x.amount, x.amount, x.amount, x.card.id);
      d.prepare("INSERT INTO nb_card_txns (card_id, posted_at, dir, amount_paise, merchant, category) VALUES (?,?,'CR',?,?,'Payment')")
        .run(x.card.id, at, x.amount, `Payment received, thank you (${ref})`);
    }
    post(d, { ref, at, legs });
    d.prepare(`INSERT INTO nb_payments (ref, idem_key, customer_id, kind, from_account_id, to_account_id, beneficiary_id, biller_id, card_id,
      payee_name, payee_detail, amount_paise, remarks, status, utr, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
      .run(ref, idemKey, customerId, p.kind, x.from.id, x.to ? x.to.id : null, x.ben ? x.ben.id : null, x.biller ? x.biller.id : null,
        x.card ? x.card.id : null, x.payeeName, x.payeeDetail, x.amount, x.remarks || null, status, utrNo, at);

    // Alerts written by the bank to both sides.
    notify(d, customerId, 'TXN', `${u.inr(x.amount)} debited`, `${KIND_LABEL[p.kind]} to ${x.payeeName} from ${u.maskAccount(x.from.number)}. Ref ${ref}.`, at);
    const payeePrefs = p.kind === 'NEOM' ? JSON.parse((d.prepare('SELECT alert_prefs FROM nb_customers WHERE id = ?').get(x.to.customer_id) || {}).alert_prefs || '{}') : {};
    if (p.kind === 'NEOM' && x.to.customer_id !== customerId && x.amount >= (payeePrefs.txnAbove || 0)) {
      notify(d, x.to.customer_id, 'TXN', `${u.inr(x.amount)} credited`, `From ${payer} to ${u.maskAccount(x.to.number)}. Ref ${ref}.`, at);
    }
    if (THIRD_PARTY.includes(p.kind) && x.amount >= LIMITS.largeAlert) {
      notify(d, customerId, 'SECURITY', 'Large transfer', `${u.inr(x.amount)} sent to ${x.payeeName}. Not you? Block net banking: call ${u.BANK.care}.`, at);
    }
    const payment = d.prepare('SELECT * FROM nb_payments WHERE ref = ?').get(ref);
    return { payment, duplicate: false, toCustomer: x.to ? x.to.customer_id : null };
  });
}

// ---------------------------------------------------------------- fixed deposits
function fdQuote(customer, amount, days) {
  const bps = rates.fdRateBps(days, !!customer.senior);
  if (!bps) throw new BankError('Choose a tenure between 7 days and 10 years.');
  const maturity = rates.maturityPaise(amount, bps, days);
  const maturityDate = new Date(Date.now() + days * 86400000).toISOString();
  return { bps, maturity, interest: maturity - amount, maturityDate, days };
}

function openFd(d, customerId, { accountId, amount, days }) {
  return tx(d, () => {
    const customer = d.prepare('SELECT * FROM nb_customers WHERE id = ?').get(customerId);
    const acct = ownAccount(d, customerId, accountId);
    if (amount < 1000000) throw new BankError('Minimum deposit is ₹10,000.');
    if (amount > 1000000000) throw new BankError('Deposits above ₹1 crore are booked at the branch.');
    if (amount > acct.balance_paise) throw new BankError(`Insufficient available balance. Available: ${u.inr(acct.balance_paise)}.`, 'INSUFFICIENT_FUNDS');
    const q = fdQuote(customer, amount, days);
    const number = u.ref('FD', 10);
    const at = now();
    post(d, { ref: number, at, legs: [
      { accountId: acct.id, dir: 'DR', amount, channel: 'FD', category: 'Investments', narration: `FD BOOKED/${number}/${q.days} days @ ${rates.pct(q.bps)}` },
      { accountId: glId(d, 'FD'), dir: 'CR', amount, channel: 'FD', category: 'Settlement', narration: `FD BOOKED/${number}` },
    ] });
    d.prepare(`INSERT INTO nb_deposits (customer_id, number, account_id, principal_paise, rate_bps, tenure_days, opened_at, maturity_date, maturity_paise)
      VALUES (?,?,?,?,?,?,?,?,?)`).run(customerId, number, acct.id, amount, q.bps, days, at, q.maturityDate, q.maturity);
    notify(d, customerId, 'TXN', 'Fixed deposit opened', `${number}: ${u.inr(amount)} for ${days} days at ${rates.pct(q.bps)}. Matures ${u.fmtDate(q.maturityDate)}.`, at);
    return d.prepare('SELECT * FROM nb_deposits WHERE number = ?').get(number);
  });
}

function closeFd(d, customerId, id) {
  return tx(d, () => {
    const fd = d.prepare('SELECT * FROM nb_deposits WHERE id = ? AND customer_id = ?').get(Number(id) || 0, customerId);
    if (!fd) throw new BankError('Deposit not found.', 'NOT_FOUND');
    if (fd.status !== 'ACTIVE') throw new BankError('This deposit is already closed.');
    const customer = d.prepare('SELECT * FROM nb_customers WHERE id = ?').get(customerId);
    const q = rates.prematureQuote(fd, Date.now(), !!customer.senior);
    const at = now();
    const ref = `${fd.number}C`;
    const legs = [
      { accountId: glId(d, 'FD'), dir: 'DR', amount: fd.principal_paise, channel: 'FD', category: 'Settlement', narration: `FD CLOSED/${fd.number}` },
      { accountId: fd.account_id, dir: 'CR', amount: q.payout, channel: 'FD', category: 'Investments', narration: `FD PREMATURE CLOSURE/${fd.number}/${q.heldDays} days @ ${rates.pct(q.bps)}` },
    ];
    if (q.interest > 0) legs.push({ accountId: glId(d, 'INTEREST'), dir: 'DR', amount: q.interest, channel: 'FD', category: 'Settlement', narration: `FD INTEREST/${fd.number}` });
    post(d, { ref, at, legs });
    d.prepare("UPDATE nb_deposits SET status = 'CLOSED', closed_at = ?, closure_paise = ?, closure_bps = ? WHERE id = ?").run(at, q.payout, q.bps, fd.id);
    notify(d, customerId, 'TXN', 'Fixed deposit closed', `${fd.number} closed early. ${u.inr(q.payout)} credited (interest ${u.inr(q.interest)}).`, at);
    return { fd, quote: q };
  });
}

// ---------------------------------------------------------------- cards
const CARD_CAPS = { atm_limit: 10000000, pos_limit: 50000000, online_limit: 50000000 };
const CARD_STATUS = { ACTIVE: 'Active', TEMP_BLOCKED: 'Temporarily blocked', HOTLISTED: 'Blocked permanently' };

function ownCard(d, customerId, id) {
  const c = d.prepare('SELECT * FROM nb_cards WHERE id = ? AND customer_id = ?').get(Number(id) || 0, customerId);
  if (!c) throw new BankError('Card not found.', 'NOT_FOUND');
  return c;
}

/**
 * Would the card be approved for this use? Used by the authorisation switch:
 * blocked cards and switched-off channels are always declined.
 */
function authorise(card, channel, amount, { international = false } = {}) {
  if (card.status !== 'ACTIVE') return { ok: false, reason: CARD_STATUS[card.status] };
  const map = { ATM: ['atm_on', 'atm_limit'], POS: ['pos_on', 'pos_limit'], ONLINE: ['online_on', 'online_limit'], CONTACTLESS: ['contactless_on', 'pos_limit'] };
  const [flag, limit] = map[channel] || [];
  if (!flag || !card[flag]) return { ok: false, reason: `${channel} use is switched off` };
  if (international && !card.intl_on) return { ok: false, reason: 'International use is switched off' };
  if (amount > card[limit]) return { ok: false, reason: 'Above the limit you set' };
  return { ok: true };
}

function setCardStatus(d, customerId, id, action) {
  return tx(d, () => {
    const c = ownCard(d, customerId, id);
    if (c.status === 'HOTLISTED') throw new BankError('This card is permanently blocked and cannot be changed. A replacement card has been requested.');
    if (action === 'block') {
      if (c.status === 'TEMP_BLOCKED') return c;
      d.prepare("UPDATE nb_cards SET status = 'TEMP_BLOCKED', block_reason = 'Blocked by customer' WHERE id = ?").run(c.id);
      notify(d, customerId, 'SECURITY', 'Card blocked', `Card ${u.maskAccount(c.last4)} is temporarily blocked. Unblock any time in net banking.`);
    } else if (action === 'unblock') {
      if (c.status === 'ACTIVE') return c;
      d.prepare("UPDATE nb_cards SET status = 'ACTIVE', block_reason = NULL WHERE id = ?").run(c.id);
      notify(d, customerId, 'SECURITY', 'Card unblocked', `Card ${u.maskAccount(c.last4)} is active again.`);
    } else if (action === 'hotlist') {
      d.prepare("UPDATE nb_cards SET status = 'HOTLISTED', block_reason = 'Reported lost/stolen' WHERE id = ?").run(c.id);
      const sr = u.ref('SR', 9);
      const t = now();
      d.prepare(`INSERT INTO nb_requests (ref, customer_id, type, card_id, summary, status, created_at, updated_at)
        VALUES (?,?,'CARD_REPLACEMENT',?,?,'Submitted',?,?)`).run(sr, customerId, c.id, `Replacement for ${c.product} ${u.maskAccount(c.last4)} (reported lost/stolen)`, t, t);
      notify(d, customerId, 'SECURITY', 'Card blocked permanently', `Card ${u.maskAccount(c.last4)} reported lost/stolen. Replacement request ${sr} raised.`);
    } else {
      throw new BankError('Unknown action.');
    }
    return d.prepare('SELECT * FROM nb_cards WHERE id = ?').get(c.id);
  });
}

function setCardControls(d, customerId, id, ctl) {
  return tx(d, () => {
    const c = ownCard(d, customerId, id);
    if (c.status !== 'ACTIVE') throw new BankError('Unblock the card before changing its controls.');
    for (const [k, cap] of Object.entries(CARD_CAPS)) {
      if (ctl[k] < 0 || ctl[k] > cap) throw new BankError(`Limit must be between ₹0 and ${u.inr(cap, { decimals: 0 })}.`);
    }
    d.prepare(`UPDATE nb_cards SET atm_on = ?, pos_on = ?, online_on = ?, intl_on = ?, contactless_on = ?,
      atm_limit = ?, pos_limit = ?, online_limit = ? WHERE id = ?`)
      .run(ctl.atm_on ? 1 : 0, ctl.pos_on ? 1 : 0, ctl.online_on ? 1 : 0, ctl.intl_on ? 1 : 0, ctl.contactless_on ? 1 : 0,
        ctl.atm_limit, ctl.pos_limit, ctl.online_limit, c.id);
    return d.prepare('SELECT * FROM nb_cards WHERE id = ?').get(c.id);
  });
}

module.exports = {
  LIMITS, KIND_LABEL, STATUS_LABEL, THIRD_PARTY, CARD_CAPS, CARD_STATUS,
  notify, ownAccount, headroom, prepare, execute, fdQuote, openFd, closeFd,
  ownCard, authorise, setCardStatus, setCardControls,
};
