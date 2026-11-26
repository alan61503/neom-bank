'use strict';
/*
 * Net banking seed: customers, accounts, ~3 months of ledger history (every entry
 * a balanced double-entry journal), cards, billers, deposits, payees, service
 * requests and alerts. Called at the end of lib/demo-seed.js with the db module.
 * Idempotent: does nothing if customers already exist.
 */
const cr = require('../crypto');
const u = require('./util');
const rates = require('./rates');
const { glId, tx, post } = require('./ledger');

const DAY = 86400000;

// Deterministic PRNG so every fresh database tells the same story.
function rng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6D2B79F5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const BRANCHES = {
  NEOM0000101: 'Bengaluru – MG Road', NEOM0000102: 'Mumbai – Fort', NEOM0000103: 'Hyderabad – Banjara Hills',
  NEOM0000104: 'Kochi – Marine Drive', NEOM0000105: 'Chennai – T. Nagar', NEOM0000106: 'Jaipur – C-Scheme', NEOM0000107: 'Pune – Baner',
};

const CUSTOMERS = [
  { id: '51204471', name: 'Ananya Iyer', password: 'Neom@Ananya1', branch: 'NEOM0000101', mobile: '9845012736', email: 'ananya.iyer.blr@gmail.com',
    pan: 'BQKPI4417N', address: 'Flat 304, Lakeview Residency, 6th Cross, Indiranagar, Bengaluru 560038',
    accounts: [{ type: 'SAVINGS', product: 'Neom Salary Account', opening: 18500000, nominee: 'Lakshmi Iyer (Mother)' }],
    salary: { from: 'HALCYON SOFTWORKS PVT LTD', amount: 14250000 }, rent: { to: 'R SRINIVASAN', amount: 3200000 },
    spend: 1.25, credit: { product: 'Neom Platinum Credit Card', limit: 30000000 }, fd: [{ amount: 50000000, days: 456, ago: 41 }],
    billers: [['Electricity', 'Deccan Power Distribution Ltd', '1204471983', 'Home electricity', 214600],
      ['Mobile postpaid', 'Airwave Mobile', '9845012736', 'My mobile', 79900], ['Broadband', 'CityLink Fibre', 'CLF20984417', 'Home broadband', 117800]] },
  { id: '51209388', name: 'Rohan Mehta', password: 'Neom@Rohan2', branch: 'NEOM0000102', mobile: '9820457712', email: 'rohan.mehta.mum@gmail.com',
    pan: 'CHTPM2291K', address: '12 B, Sagar Darshan CHS, Linking Road, Bandra West, Mumbai 400050',
    accounts: [{ type: 'SAVINGS', product: 'Neom Classic Savings Account', opening: 6200000, nominee: 'Neha Mehta (Spouse)' }],
    salary: { from: 'WESTBRIDGE LOGISTICS LTD', amount: 9680000 }, rent: { to: 'SHAH PROPERTIES', amount: 2800000 },
    spend: 1.0, credit: { product: 'Neom Rewards Credit Card', limit: 15000000 },
    billers: [['Electricity', 'Western Grid Power Ltd', '000183920451', 'Flat electricity', 286300], ['Mobile postpaid', 'Skyline Mobile', '9820457712', 'Mobile', 59900]] },
  { id: '51213042', name: 'Kavya Reddy', password: 'Neom@Kavya3', branch: 'NEOM0000103', mobile: '9849332018', email: 'kavya.reddy.studio@gmail.com',
    pan: 'AWZPR8830D', address: 'Plot 22, Road No. 3, Banjara Hills, Hyderabad 500034',
    accounts: [{ type: 'SAVINGS', product: 'Neom Classic Savings Account', opening: 4100000, nominee: 'Srinivas Reddy (Father)' },
      { type: 'CURRENT', product: 'Neom Business Current Account', opening: 23800000, nominee: null }],
    business: { name: 'KAVYA REDDY DESIGN STUDIO', clients: ['ORBIT RETAIL PVT LTD', 'PEARL CITY ESTATES', 'TALLYHO FOODS LLP'] },
    spend: 0.9, billers: [['Broadband', 'FibreNet Broadband', 'FNB7734120', 'Studio broadband', 141600]] },
  { id: '51217756', name: 'Arjun Nair', password: 'Neom@Arjun4', branch: 'NEOM0000104', mobile: '9447120584', email: 'arjun.nair.kochi@gmail.com',
    pan: 'DLMPN5512Q', address: 'Thottathil House, Panampilly Nagar, Kochi 682036',
    accounts: [{ type: 'SAVINGS', product: 'Neom Classic Savings Account', opening: 3400000, nominee: 'Divya Nair (Spouse)' }],
    salary: { from: 'MALABAR PORT SERVICES LTD', amount: 7840000 }, rent: null, spend: 0.85,
    billers: [['Electricity', 'Coastal Electricity Supply Co.', '1155200394771', 'Home electricity', 168200]] },
  { id: '51221604', name: 'Meera Krishnan', password: 'Neom@Meera5', branch: 'NEOM0000105', senior: 1, mobile: '9840276631', email: 'meera.krishnan.chn@gmail.com',
    pan: 'AJXPK1034H', address: '7, Lakshmi Street, T. Nagar, Chennai 600017',
    accounts: [{ type: 'SAVINGS', product: 'Neom Senior Citizens Savings Account', opening: 9600000, nominee: 'Karthik Krishnan (Son)' }],
    pension: { amount: 6235000 }, spend: 0.55,
    fd: [{ amount: 200000000, days: 730, ago: 300 }, { amount: 75000000, days: 365, ago: 62 }],
    billers: [['Electricity', 'Southern Power Distribution Ltd', '0921476615', 'House electricity', 96400], ['Piped gas', 'Metro City Gas', 'MCG8812094', 'Kitchen gas', 74300]] },
  { id: '51226819', name: 'Vikram Singh Rathore', password: 'Neom@Vikram6', branch: 'NEOM0000106', mobile: '9829104455', email: 'vikram.rathore.jpr@gmail.com',
    pan: 'BNRPR6648L', address: 'B-41, Ashok Marg, C-Scheme, Jaipur 302001',
    accounts: [{ type: 'CURRENT', product: 'Neom Business Current Account', opening: 142000000, nominee: null },
      { type: 'SAVINGS', product: 'Neom Privilege Savings Account', opening: 38500000, nominee: 'Radhika Rathore (Spouse)' }],
    business: { name: 'RATHORE HANDICRAFTS', clients: ['ARTISAN EXPORTS CO', 'HERITAGE HOME DECOR', 'DESERT CRAFTS EMPORIUM', 'PINK CITY TEXTILES'] },
    spend: 1.6, credit: { product: 'Neom Signature Credit Card', limit: 50000000 }, fd: [{ amount: 150000000, days: 1095, ago: 180 }],
    billers: [['Electricity', 'Western Grid Power Ltd', '210044871236', 'Showroom electricity', 1874200], ['Mobile postpaid', 'Airwave Mobile', '9829104455', 'Mobile', 99900]] },
  { id: '51230527', name: 'Fatima Sheikh', password: 'Neom@Fatima7', branch: 'NEOM0000107', mobile: '9822650193', email: 'fatima.sheikh.pune@gmail.com',
    pan: 'EKTPS3307M', address: 'A-503, Green Meadows, Baner Road, Pune 411045',
    accounts: [{ type: 'SAVINGS', product: 'Neom Classic Savings Account', opening: 2900000, nominee: 'Aamir Sheikh (Brother)' }],
    salary: { from: 'SAHYADRI DIAGNOSTICS PVT LTD', amount: 6825000 }, rent: { to: 'P KULKARNI', amount: 1900000 }, spend: 0.8,
    billers: [['Mobile postpaid', 'Skyline Mobile', '9822650193', 'Mobile', 49900], ['Broadband', 'CityLink Fibre', 'CLF55120731', 'Home broadband', 82600]] },
];

const MERCHANTS = {
  'Food & dining': [['Annapoorna Tiffin Centre', 90, 450], ['Spice Route Kitchen', 450, 2400], ['Hotel Sagar Veg', 180, 900], ['Bombay Bakers', 120, 650], ['Coastal Curry House', 600, 2800]],
  Groceries: [['Green Leaf Supermart', 600, 4800], ['Lakshmi Provision Stores', 250, 1800], ['Daily Fresh Vegetables', 120, 700], ['Nandan Dairy', 60, 420]],
  Shopping: [['Trends Fashion Hub', 900, 6500], ['Urban Footwear', 1200, 4200], ['Book Nook', 300, 1600], ['HomeStyle Furnishings', 1500, 9000]],
  Fuel: [['Metro Fuel Station', 500, 3000], ['Highway Service Station', 800, 3500]],
  Health: [['Sanjeevini Pharmacy', 150, 1800], ['Wellness Diagnostics', 900, 3500]],
  Travel: [['RedLine Cabs', 150, 900], ['Metro Rail Card Recharge', 200, 1000], ['Skyways Travels', 3500, 14000]],
  Entertainment: [['Galaxy Cinemas', 400, 1400], ['StreamBox Subscription', 149, 649]],
};
const CAT_WEIGHTS = [['Food & dining', 7], ['Groceries', 5], ['Shopping', 2], ['Fuel', 2], ['Health', 1], ['Travel', 3], ['Entertainment', 1]];
const ATMS = ['NEOM ATM MG ROAD', 'NEOM ATM KORAMANGALA', 'NEOM ATM FORT', 'NEOM ATM BANJARA HILLS', 'NEOM ATM T NAGAR', 'NEOM ATM C-SCHEME', 'NEOM ATM BANER'];

function seed(dbModule) {
  const d = dbModule.get();
  if (d.prepare('SELECT COUNT(*) AS c FROM nb_customers').get().c) return;
  const r = rng(26112026);
  const pick = (arr) => arr[Math.floor(r() * arr.length)];
  const between = (a, b) => Math.round(a + r() * (b - a));
  const T0 = Date.now();
  const at = (daysAgo, hour = 10, min = 0) => {
    const day = u.istDayStart(new Date(T0 - daysAgo * DAY));
    return new Date(Date.parse(day) + (hour * 60 + min) * 60000).toISOString();
  };
  const rrn = () => u.ref('', 12);

  tx(d, () => {
    const GLX = (k) => glId(d, k);
    const insCust = d.prepare(`INSERT INTO nb_customers (id, name, segment, senior, home_branch, mobile_enc, email_enc, pan_enc, address_enc,
      password_hash, pw_changed_at, alert_prefs, last_login_at, last_login_ip, prev_login_at, prev_login_ip, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`);
    const insAcct = d.prepare(`INSERT INTO nb_accounts (customer_id, number, type, product, branch_ifsc, balance_paise, nominee, opened_at)
      VALUES (?,?,?,?,?,0,?,?)`);
    const events = []; // { t, legs, ref }
    const acctOf = {};  // customerId -> [account rows]

    CUSTOMERS.forEach((c, ci) => {
      const created = at(400 + ci * 37);
      insCust.run(c.id, c.name, c.business ? 'Individual · Proprietor' : 'Individual', c.senior || 0, c.branch,
        u.seal(c.mobile), u.seal(c.email), u.seal(c.pan), u.seal(c.address), cr.hashPassword(c.password), at(120 + ci * 9),
        JSON.stringify({ txnAbove: 0, login: true, beneficiary: true, card: true }),
        at(2 + (ci % 3), 9 + ci, 12), `49.207.${40 + ci}.${110 + ci * 7}`, at(6 + ci, 20, 41), `49.207.${40 + ci}.${18 + ci * 3}`, created);
      acctOf[c.id] = c.accounts.map((a, ai) => {
        const number = `${c.branch.slice(-3)}${a.type === 'SAVINGS' ? '01' : '02'}${String(40001 + ci * 211 + ai * 17).padStart(7, '0')}`;
        const info = insAcct.run(c.id, number, a.type, a.product, c.branch, a.nominee, created);
        const row = { id: Number(info.lastInsertRowid), number, ...a };
        events.push({ t: at(95, 9, ci), ref: u.ref('BF', 10), legs: [
          { accountId: GLX('INWARD'), dir: 'DR', amount: a.opening, channel: 'SYS', category: 'Settlement', narration: 'BALANCE B/F' },
          { accountId: row.id, dir: 'CR', amount: a.opening, channel: 'SYS', category: 'Opening balance', narration: 'BALANCE BROUGHT FORWARD' }] });
        return row;
      });
    });

    const dr = (acct, glKey, amount, channel, category, narration) => [
      { accountId: acct.id, dir: 'DR', amount, channel, category, narration },
      { accountId: GLX(glKey), dir: 'CR', amount, channel, category: 'Settlement', narration }];
    const crd = (acct, glKey, amount, channel, category, narration) => [
      { accountId: GLX(glKey), dir: 'DR', amount, channel, category: 'Settlement', narration },
      { accountId: acct.id, dir: 'CR', amount, channel, category, narration }];

    // ------------------------------------------------ monthly and daily activity, last ~92 days
    for (const c of CUSTOMERS) {
      const sb = acctOf[c.id].find((a) => a.type === 'SAVINGS');
      const ca = acctOf[c.id].find((a) => a.type === 'CURRENT');
      for (let back = 92; back >= 1; back--) {
        const date = new Date(T0 - back * DAY);
        const dom = Number(u.istDate(date).slice(8, 10));
        const mon = u.MONTHS[Number(u.istDate(date).slice(5, 7)) - 1].toUpperCase();
        const yr = u.istDate(date).slice(0, 4);
        if (c.salary && dom === 1) {
          events.push({ t: at(back, 10, 5), legs: crd(sb, 'INWARD', c.salary.amount, 'NEFT', 'Salary', `NEFT CR/${u.ref('N', 10)}/${c.salary.from}/SALARY ${mon} ${yr}`) });
        }
        if (c.pension && dom === 1) {
          events.push({ t: at(back, 9, 40), legs: crd(sb, 'INWARD', c.pension.amount, 'NEFT', 'Salary', `PENSION CR/${mon} ${yr}/PPO 0447120`) });
        }
        if (c.rent && dom === 5) {
          events.push({ t: at(back, 8, 30), legs: dr(sb, 'IMPS_OUT', c.rent.amount, 'IMPS', 'Rent', `IMPS/${rrn()}/RENT ${mon}/${c.rent.to}`) });
        }
        if (dom === 10) {
          (c.billers || []).forEach(([cat, provider, consumer], bi) => {
            const amt = Math.round(between(60, 140) / 100 * (cat === 'Electricity' ? 220000 : 90000) * (c.spend > 1.2 ? 1.6 : 1));
            events.push({ t: at(back, 19, 10 + bi), legs: dr(sb, 'BILLPAY', amt, 'BILLPAY', 'Bills & utilities', `BILLPAY/${u.ref('NB', 12)}/${provider}/XXXX${consumer.slice(-4)}`) });
          });
        }
        if (c.credit && dom === 18) {
          events.push({ t: at(back, 11, 0), legs: dr(sb, 'CARDS', between(1800000, 4200000) * (c.spend > 1.2 ? 2 : 1), 'CARDPAY', 'Card payments', `CC PAYMENT/${u.ref('NB', 12)}/AUTOPAY`) });
        }
        // daily UPI / card spends
        const n = r() < 0.35 * c.spend ? 2 : r() < 0.6 ? 1 : 0;
        for (let k = 0; k < n; k++) {
          const total = CAT_WEIGHTS.reduce((s, w) => s + w[1], 0);
          let x = r() * total; let cat = CAT_WEIGHTS[0][0];
          for (const [name, w] of CAT_WEIGHTS) { if ((x -= w) < 0) { cat = name; break; } }
          const [m, lo, hi] = pick(MERCHANTS[cat]);
          const amt = Math.round(between(lo, hi) * c.spend) * 100;
          const pos = r() < 0.25;
          events.push({ t: at(back, between(8, 21), between(0, 59)), legs: pos
            ? dr(sb, 'CARD_SETTLE', amt, 'POS', cat, `POS/${m.toUpperCase()}/${u.ref('', 6)}`)
            : dr(sb, 'UPI', amt, 'UPI', cat, `UPI/DR/${rrn()}/${m}`) });
        }
        if (r() < 0.05) {
          events.push({ t: at(back, between(9, 20), between(0, 59)), legs: dr(sb, 'CASH', between(2, 10) * 100000, 'ATM', 'Cash', `ATM WDL/${pick(ATMS)}/${u.ref('', 6)}`) });
        }
        if (ca && c.business) {
          if (r() < 0.18) {
            events.push({ t: at(back, between(10, 17), between(0, 59)), legs: crd(ca, 'INWARD', between(15000, 85000) * 100 * (c.spend > 1.2 ? 2 : 1), 'NEFT', 'Business receipts', `NEFT CR/${u.ref('N', 10)}/${pick(c.business.clients)}/INV ${between(1100, 1999)}`) });
          }
          if (r() < 0.12) {
            events.push({ t: at(back, between(10, 17), between(0, 59)), legs: dr(ca, 'NEFT_OUT', between(8000, 45000) * 100, 'NEFT', 'Vendor payments', `NEFT/${u.ref('NEOMN', 11)}/${pick(['SHREE PACKAGING', 'KRISHNA TRANSPORT', 'RAW SILK TRADERS', 'PRINTWELL PRESS'])}`) });
          }
          if (dom === 20) {
            events.push({ t: at(back, 12, 30), legs: dr(ca, 'NEFT_OUT', between(30000, 90000) * 100, 'NEFT', 'Taxes', `GST CHALLAN/${u.ref('CPIN', 10)}`) });
          }
          if (dom === 2) {
            events.push({ t: at(back, 11, 15), legs: [
              { accountId: ca.id, dir: 'DR', amount: 10000000, channel: 'IFT', category: 'Self transfer', narration: `IFT/SELF/To ${u.maskAccount(sb.number)}/Monthly draw` },
              { accountId: sb.id, dir: 'CR', amount: 10000000, channel: 'IFT', category: 'Self transfer', narration: `IFT/SELF/From ${u.maskAccount(ca.number)}/Monthly draw` }] });
          }
        }
        if (dom === 30 && u.istDate(date).slice(5, 7) === '09') {
          events.push({ t: at(back, 23, 50), interest: sb, legs: null });
        }
      }
    }
    // a few payments between Neom customers (so statements show them both sides)
    const [ananya, rohan] = [acctOf['51204471'][0], acctOf['51209388'][0]];
    const meera = acctOf['51221604'][0];
    events.push({ t: at(33, 21, 14), legs: [
      { accountId: ananya.id, dir: 'DR', amount: 1240000, channel: 'IFT', category: 'Transfers', narration: 'IFT/NB410228731905/Rohan Mehta/Goa trip share' },
      { accountId: rohan.id, dir: 'CR', amount: 1240000, channel: 'IFT', category: 'Transfers in', narration: 'IFT/NB410228731905/Ananya Iyer/Goa trip share' }] });
    events.push({ t: at(12, 18, 2), legs: [
      { accountId: ananya.id, dir: 'DR', amount: 500000, channel: 'IFT', category: 'Transfers', narration: 'IFT/NB410287640012/Meera Krishnan/Diwali' },
      { accountId: meera.id, dir: 'CR', amount: 500000, channel: 'IFT', category: 'Transfers in', narration: 'IFT/NB410287640012/Ananya Iyer/Diwali' }] });

    events.sort((a, b) => a.t.localeCompare(b.t));
    const bal = d.prepare('SELECT balance_paise FROM nb_accounts WHERE id = ?');
    for (const e of events) {
      let legs = e.legs;
      if (e.interest) { // quarterly savings interest on the closing balance
        const amt = Math.floor(bal.get(e.interest.id).balance_paise * 0.0275 / 4);
        if (amt <= 0) continue;
        legs = crd(e.interest, 'INTEREST', amt, 'INT', 'Interest', 'SB INTEREST 01-07-2026 TO 30-09-2026');
      }
      try { post(d, { ref: e.ref || u.ref('S', 11), at: e.t, legs }); } catch (err) { if (err.code !== 'INSUFFICIENT_FUNDS') throw err; }
    }

    // ------------------------------------------------ fixed deposits
    const insFd = d.prepare(`INSERT INTO nb_deposits (customer_id, number, account_id, principal_paise, rate_bps, tenure_days, opened_at, maturity_date, maturity_paise)
      VALUES (?,?,?,?,?,?,?,?,?)`);
    for (const c of CUSTOMERS) {
      for (const f of c.fd || []) {
        const acct = acctOf[c.id][0];
        const bps = rates.fdRateBps(f.days, !!c.senior);
        const opened = new Date(T0 - f.ago * DAY).toISOString();
        const number = u.ref('FD', 10);
        // booked from the account: funded by an inward credit on the same day, so history stays consistent
        post(d, { ref: u.ref('S', 11), at: opened, legs: crd(acct, 'INWARD', f.amount, 'NEFT', 'Transfers in', `NEFT CR/${u.ref('N', 10)}/${c.name.toUpperCase()}/OWN FUNDS`) });
        post(d, { ref: number, at: new Date(Date.parse(opened) + 60000).toISOString(), legs: [
          { accountId: acct.id, dir: 'DR', amount: f.amount, channel: 'FD', category: 'Investments', narration: `FD BOOKED/${number}/${f.days} days @ ${rates.pct(bps)}` },
          { accountId: GLX('FD'), dir: 'CR', amount: f.amount, channel: 'FD', category: 'Settlement', narration: `FD BOOKED/${number}` }] });
        insFd.run(c.id, number, acct.id, f.amount, bps, f.days, opened, new Date(Date.parse(opened) + f.days * DAY).toISOString(), rates.maturityPaise(f.amount, bps, f.days));
      }
    }

    // ------------------------------------------------ cards
    const insCard = d.prepare(`INSERT INTO nb_cards (customer_id, kind, product, account_id, last4, pan_fp, exp_month, exp_year, name_on_card,
      intl_on, credit_limit, outstanding, stmt_balance, min_due, stmt_date, due_date, reward_points, issued_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`);
    const insCt = d.prepare('INSERT INTO nb_card_txns (card_id, posted_at, dir, amount_paise, merchant, category) VALUES (?,?,?,?,?,?)');
    CUSTOMERS.forEach((c, ci) => {
      const embossed = c.name.toUpperCase().slice(0, 21);
      for (const a of acctOf[c.id]) {
        const pan = `5${String(between(100000000000000, 999999999999999))}`;
        insCard.run(c.id, 'DEBIT', a.type === 'CURRENT' ? 'Neom Business Debit Card' : 'Neom Platinum Debit Card', a.id, pan.slice(-4), u.fingerprint(pan),
          between(1, 12), 2028 + (ci % 3), embossed, 0, null, 0, 0, 0, null, null, 0, at(300));
      }
      if (c.credit) {
        const pan = `4${String(between(100000000000000, 999999999999999))}`;
        const stmtDate = at(8);
        const info = insCard.run(c.id, 'CREDIT', c.credit.product, null, pan.slice(-4), u.fingerprint(pan), between(1, 12), 2029, embossed, 1,
          c.credit.limit, 0, 0, 0, stmtDate, new Date(Date.parse(stmtDate) + 20 * DAY).toISOString(), between(2400, 18800), at(500));
        const cardId = Number(info.lastInsertRowid);
        let out = 0; let stmt = 0;
        for (let k = 0; k < 16; k++) {
          const cat = pick(CAT_WEIGHTS)[0];
          const [m, lo, hi] = pick(MERCHANTS[cat]);
          const amt = Math.round(between(lo, hi) * c.spend * 1.4) * 100;
          const back = between(1, 38);
          insCt.run(cardId, at(back, between(9, 22), between(0, 59)), 'DR', amt, m, cat);
          out += amt; if (back > 8) stmt += amt;
        }
        d.prepare('UPDATE nb_cards SET outstanding = ?, stmt_balance = ?, min_due = ? WHERE id = ?').run(out, stmt, Math.max(20000, Math.round(stmt * 0.05)), cardId);
      }
    });

    // ------------------------------------------------ billers with current bills
    const insB = d.prepare(`INSERT INTO nb_billers (customer_id, category, provider, consumer_enc, consumer_mask, nickname, due_paise, due_date, bill_period, created_at)
      VALUES (?,?,?,?,?,?,?,?,?,?)`);
    const period = `${u.MONTHS[(new Date().getMonth() + 11) % 12]} ${new Date().getFullYear()}`;
    for (const c of CUSTOMERS) {
      (c.billers || []).forEach(([cat, provider, consumer, nick, due], bi) => {
        insB.run(c.id, cat, provider, u.seal(consumer), `XXXX${consumer.slice(-4)}`, nick, due, at(-(4 + bi * 3)), period, at(200));
      });
    }

    // ------------------------------------------------ payees
    const insBen = d.prepare(`INSERT INTO nb_beneficiaries (customer_id, kind, nickname, name, account_enc, account_last4, ifsc, bank_name, target_account_id, status, created_at, activated_at, cooling_until)
      VALUES (?,?,?,?,?,?,?,?,?,'ACTIVE',?,?,?)`);
    const neomPayee = (from, toCid, nick, ago) => {
      const toAcct = acctOf[toCid][0];
      const toCust = CUSTOMERS.find((x) => x.id === toCid);
      insBen.run(from, 'NEOM', nick, toCust.name, u.seal(toAcct.number), toAcct.number.slice(-4), toCust.branch, 'Neom Bank', toAcct.id, at(ago), at(ago), at(ago - 1));
    };
    const otherPayee = (from, nick, name, acct, ifsc, bank, ago) => insBen.run(from, 'OTHER', nick, name, u.seal(acct), acct.slice(-4), ifsc, bank, null, at(ago), at(ago), at(ago - 1));
    neomPayee('51204471', '51209388', 'Rohan', 120);
    neomPayee('51204471', '51221604', 'Meera aunty', 60);
    otherPayee('51204471', 'Landlord', 'R Srinivasan', '20114587330912', 'SUCB0000214', 'Sahyadri Urban Co-operative Bank', 200);
    neomPayee('51209388', '51204471', 'Ananya', 118);
    otherPayee('51209388', 'Shah Properties', 'Shah Properties', '50200041127734', 'CGRB0001107', 'Coromandel Gramin Bank', 240);
    neomPayee('51213042', '51226819', 'Rathore Handicrafts', 90);
    neomPayee('51226819', '51213042', 'Kavya Studio', 95);
    neomPayee('51221604', '51204471', 'Ananya', 58);
    neomPayee('51230527', '51217756', 'Arjun', 75);
    neomPayee('51217756', '51230527', 'Fatima', 70);

    // ------------------------------------------------ service requests, notifications, login history
    const insSr = d.prepare(`INSERT INTO nb_requests (ref, customer_id, type, account_id, summary, status, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?)`);
    const insN = d.prepare('INSERT INTO nb_notifications (customer_id, at, kind, title, body, read_at) VALUES (?,?,?,?,?,?)');
    const insL = d.prepare('INSERT INTO nb_login_events (customer_id, at, ip, device, outcome) VALUES (?,?,?,?,?)');
    CUSTOMERS.forEach((c, ci) => {
      const a = acctOf[c.id][0];
      insSr.run(u.ref('SR', 9), c.id, 'CHEQUE_BOOK', a.id, `Cheque book, 25 leaves, for ${u.maskAccount(a.number)}`, 'Delivered', at(70 + ci), at(64 + ci));
      insN.run(c.id, at(64 + ci, 15), 'SERVICE', 'Cheque book delivered', `25-leaf cheque book for ${u.maskAccount(a.number)} delivered to your registered address.`, at(63));
      insN.run(c.id, at(3 + ci % 3, 9, 30), 'SECURITY', 'New login to net banking', 'Signed in from Chrome on Windows. Not you? Call 1800 266 6366.', null);
      for (let k = 0; k < 4; k++) insL.run(c.id, at(2 + k * 4 + (ci % 3), 9 + k, 12), `49.207.${40 + ci}.${110 + k}`, k % 2 ? 'Chrome on Android' : 'Chrome on Windows', 'SUCCESS');
    });
  });
}

module.exports = { seed, CUSTOMERS, BRANCHES };
