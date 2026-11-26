'use strict';
/*
 * Public website content: product pages (features, fees, eligibility, documents,
 * FAQs), branches and navigation. Kept as data so one template renders every
 * product page consistently. Rates come from rates.js.
 */
const R = require('./rates');

const pct = R.pct;
const fdTop = Math.max(...R.FD.map((r) => r.bps));
const loan = (k) => R.LOANS.find((l) => l.key === k);

const NAV = [
  { label: 'Accounts', items: [
    ['/savings-account', 'Savings Accounts', `Up to ${pct(R.SAVINGS[1].bps)} p.a. interest`, 'wallet'],
    ['/current-account', 'Current Accounts', 'For proprietors and firms', 'briefcase'],
    ['/salary-account', 'Salary Account', 'Zero balance for employees', 'users'],
    ['/nri', 'NRI Accounts', 'NRE and NRO accounts', 'globe']] },
  { label: 'Cards', items: [
    ['/cards#debit', 'Debit Cards', 'Contactless, with card controls', 'card'],
    ['/cards#credit', 'Credit Cards', 'Rewards on every spend', 'card'],
    ['/netbanking/login', 'Pay credit card bill', 'From any Neom account', 'bill'],
    ['/netbanking/login', 'Block a card', 'Instantly in net banking', 'lock']] },
  { label: 'Loans', items: [
    ['/loans#home', 'Home Loan', `From ${pct(loan('home').fromBps)} p.a.`, 'home-loan'],
    ['/loans#personal', 'Personal Loan', `From ${pct(loan('personal').fromBps)} p.a.`, 'rupee'],
    ['/loans#car', 'Car Loan', `From ${pct(loan('car').fromBps)} p.a.`, 'car'],
    ['/loans#emi', 'EMI Calculator', 'Plan your repayments', 'calc']] },
  { label: 'Deposits', items: [
    ['/deposits', 'Fixed Deposits', `Up to ${pct(fdTop)} p.a.`, 'deposit'],
    ['/deposits#senior', 'Senior Citizen FD', `+${pct(R.SENIOR_EXTRA_BPS)} extra`, 'user'],
    ['/deposits#rd', 'Recurring Deposits', 'Save monthly from ₹500', 'refresh'],
    ['/deposits#calc', 'FD Calculator', 'See your maturity value', 'calc']] },
];

const SAVINGS_FEES = [
  ['Average monthly balance (metro / urban)', '₹10,000'],
  ['Average monthly balance (semi-urban / rural)', '₹5,000 / ₹2,500'],
  ['Charge if balance not maintained', '₹300 + GST (metro), ₹150 + GST (others)'],
  ['Neom Platinum Debit Card – annual fee', '₹299 + GST (first year free)'],
  ['ATM withdrawals – Neom ATMs', '5 free per month, then ₹21 each'],
  ['ATM withdrawals – other banks', '3 free per month (metro), then ₹21 each'],
  ['NEFT / RTGS / IMPS via net banking', 'Free'],
  ['Cheque book', '25 leaves free per year, then ₹4 per leaf'],
  ['Stop payment of cheque', '₹100 + GST per instrument'],
  ['SMS alerts', '₹15 + GST per quarter'],
  ['Duplicate statement (branch)', '₹100 + GST'],
];

const PRODUCTS = {
  'savings-account': {
    title: 'Savings Accounts', icon: 'wallet', crumb: 'Accounts',
    lead: 'Interest credited quarterly. Free online transfers. Card controls in your pocket.',
    figs: [[pct(R.SAVINGS[1].bps), 'p.a. above ₹10 lakh'], [pct(R.SAVINGS[0].bps), 'p.a. up to ₹10 lakh'], ['₹0', 'NEFT / IMPS online']],
    cta: ['Open an account', '/branches'],
    variants: [
      { name: 'Classic Savings', fig: '₹10,000', unit: 'avg. monthly balance', points: ['Platinum debit card', 'Free NEFT, RTGS, IMPS', '25 free cheque leaves a year'] },
      { name: 'Privilege Savings', fig: '₹1 lakh', unit: 'avg. monthly balance', points: ['Dedicated relationship manager', 'Unlimited Neom ATM withdrawals', 'Locker rent 50% off (first year)'] },
      { name: 'Senior Citizens Savings', fig: '₹5,000', unit: 'avg. monthly balance', points: [`+${pct(R.SENIOR_EXTRA_BPS)} on fixed deposits`, 'Doorstep cash pick-up', 'Priority counter at branches'] },
    ],
    features: [
      ['percent', 'Quarterly interest', 'Calculated on daily balance'],
      ['lock', 'Card controls', 'Block, unblock and set limits online'],
      ['transfer', 'Instant transfers', 'IMPS and Neom transfers, 24×7'],
      ['bell', 'Real-time alerts', 'On every debit and login'],
      ['deposit', 'FD in one click', 'Book deposits from net banking'],
      ['users', 'Nomination', 'Add or change nominee online'],
    ],
    fees: SAVINGS_FEES,
    eligibility: ['Resident individuals aged 18 and above', 'Minors (10+) with a guardian', 'Joint accounts up to 4 holders', 'Hindu Undivided Families (HUF)'],
    documents: ['PAN card or Form 60', 'Aadhaar or other officially valid document', 'One recent photograph', 'Current address proof, if different'],
    faqs: [
      ['How is savings interest calculated?', `On the end-of-day balance at ${pct(R.SAVINGS[0].bps)} p.a. up to ₹10 lakh and ${pct(R.SAVINGS[1].bps)} p.a. on the portion above, credited every quarter.`],
      ['What happens if I do not maintain the average balance?', 'A charge applies as shown in the fees table. It is never more than the shortfall, and your balance is never made negative.'],
      ['Can I convert my account to a Salary Account?', 'Yes. Share your employer letter at any branch; the account becomes zero-balance while salary is credited.'],
      ['How do I register for net banking?', 'Your Customer ID is in your welcome kit. Sign in with the password set at account opening; you will link an authenticator app on first sign-in.'],
    ],
  },
  'salary-account': {
    title: 'Salary Account', icon: 'users', crumb: 'Accounts',
    lead: 'Zero balance while your salary is credited. Built for employees of our corporate partners.',
    figs: [['₹0', 'minimum balance'], [pct(R.SAVINGS[0].bps), 'p.a. interest'], ['2×', 'salary as overdraft']],
    cta: ['Ask your employer', '/contact'],
    features: [
      ['wallet', 'Zero balance', 'As long as salary is credited'],
      ['card', 'Platinum debit card', 'Annual fee waived'],
      ['rupee', 'Overdraft on salary', 'Up to 2× net monthly salary'],
      ['home-loan', 'Loan offers', 'Pre-approved home and personal loans'],
      ['transfer', 'Free transfers', 'NEFT, RTGS, IMPS online'],
      ['users', 'Family accounts', 'Zero-balance accounts for spouse'],
    ],
    fees: [['Minimum balance', 'Nil while salary is credited'], ['If salary stops for 3 months', 'Converted to Classic Savings'], ['Debit card annual fee', 'Waived'], ...SAVINGS_FEES.slice(4)],
    eligibility: ['Employees of organisations with a Neom salary arrangement', 'Monthly net salary of ₹15,000 or more'],
    documents: ['Employee ID card', 'Latest salary slip or offer letter', 'PAN card', 'Aadhaar or other officially valid document'],
    faqs: [
      ['Can I keep the account if I change jobs?', 'Yes. It continues as a Classic Savings Account with the usual balance requirement.'],
    ],
  },
  'current-account': {
    title: 'Current Accounts', icon: 'briefcase', crumb: 'Accounts',
    lead: 'Unlimited transactions, high cash limits and a statement your accountant will thank you for.',
    figs: [['₹25,000', 'avg. quarterly balance'], ['₹2 lakh', 'free cash deposit / month'], ['₹0', 'NEFT / RTGS online']],
    cta: ['Visit a branch', '/branches'],
    variants: [
      { name: 'Business Current', fig: '₹25,000', unit: 'avg. quarterly balance', points: ['Free cash deposit ₹2 lakh / month', '100 free cheque leaves / quarter', 'Business debit card'] },
      { name: 'Business Current Plus', fig: '₹1 lakh', unit: 'avg. quarterly balance', points: ['Free cash deposit ₹10 lakh / month', 'Unlimited cheque leaves', 'Doorstep banking'] },
    ],
    features: [
      ['transfer', 'Bulk payments', 'Pay vendors and salaries online'],
      ['doc', 'GST-ready statements', 'Download CSV any time'],
      ['users', 'Multiple users', 'Maker-checker approvals'],
      ['card', 'Business debit card', 'Higher ATM and POS limits'],
      ['chequebook', 'Cheque services', 'Stop payment online'],
      ['headset', 'Business desk', 'Priority phone banking'],
    ],
    fees: [
      ['Average quarterly balance', '₹25,000 (Business Current)'],
      ['Charge if balance not maintained', '₹1,000 + GST per quarter'],
      ['Cash deposit at home branch', 'Free up to ₹2 lakh / month, then ₹3 per ₹1,000'],
      ['Cash deposit at other branches', '₹50,000 / day free'],
      ['NEFT / RTGS via net banking', 'Free'],
      ['Cheque book', '100 leaves free per quarter'],
      ['Demand draft', '₹2 per ₹1,000 (min ₹50, max ₹10,000)'],
      ['Stop payment of cheque', '₹100 + GST per instrument'],
    ],
    eligibility: ['Sole proprietors', 'Partnership firms and LLPs', 'Private and public limited companies', 'Trusts, societies and associations'],
    documents: ['PAN of the entity', 'GST certificate or Udyam registration', 'Partnership deed / LLP agreement / MoA & AoA', 'KYC of proprietor, partners or authorised signatories'],
    faqs: [
      ['Is interest paid on current accounts?', 'No. Current accounts do not earn interest. Park surplus funds in a fixed deposit from net banking.'],
      ['Can I add users with different rights?', 'Yes. Firms can add users who create payments and approvers who authorise them.'],
    ],
  },
  nri: {
    title: 'NRI Accounts', icon: 'globe', crumb: 'Accounts',
    lead: 'Repatriable NRE and local-income NRO accounts, managed online from anywhere.',
    figs: [[pct(R.SAVINGS[0].bps), 'p.a. NRE savings'], [pct(fdTop), 'p.a. NRE FD (15 m – 2 y)'], ['24×7', 'NRI phone banking']],
    cta: ['Talk to us', '/contact'],
    features: [
      ['globe', 'NRE Savings', 'Fully repatriable, tax-free interest in India'],
      ['wallet', 'NRO Savings', 'Rent, dividends and pension in India'],
      ['deposit', 'NRE / NRO FDs', 'Tenures from 1 to 10 years'],
      ['transfer', 'Inward remittance', 'Credited same day on receipt'],
    ],
    fees: [['Average monthly balance', '₹10,000'], ['Inward remittance', 'Free'], ['NRE to NRO transfer', 'Free'], ['Courier of cheque book abroad', '₹500 + GST']],
    eligibility: ['Non-resident Indians', 'Persons of Indian Origin / OCI cardholders'],
    documents: ['Passport with valid visa or OCI card', 'Overseas address proof', 'PAN card or Form 60', 'Recent photograph'],
    faqs: [['Is NRE interest taxable in India?', 'Interest on NRE accounts is exempt from income tax in India. It may be taxable in your country of residence.']],
  },
  cards: {
    title: 'Debit & Credit Cards', icon: 'card', crumb: 'Cards',
    lead: 'Contactless cards with controls you set yourself — channel by channel, limit by limit.',
    figs: [['4X', 'reward points on dining*'], ['50', 'days interest-free'], ['₹0', 'lost-card liability after reporting']],
    cta: ['Manage cards in net banking', '/netbanking/login'],
    showCards: true,
    variants: [
      { id: 'debit', name: 'Platinum Debit Card', fig: '₹299', unit: '+ GST annual fee', points: ['ATM ₹1 lakh / day, POS ₹5 lakh / day', 'Contactless up to ₹5,000 without PIN', 'Free airport lounge access, 2 per quarter'] },
      { id: 'credit', name: 'Rewards Credit Card', fig: '₹499', unit: '+ GST, waived on ₹1.5 lakh spend', points: ['2 points per ₹150 spent', '1% fuel surcharge waiver', 'Up to 50 days interest-free'] },
      { name: 'Signature Credit Card', fig: '₹2,999', unit: '+ GST, waived on ₹4 lakh spend', points: ['4X points on dining and travel', '8 domestic lounge visits a year', 'Forex mark-up 1.99%'] },
    ],
    features: [
      ['lock', 'Block & unblock', 'Instantly, any time'],
      ['atm', 'Channel controls', 'ATM, POS, online, contactless'],
      ['globe', 'International use', 'Off until you switch it on'],
      ['shield', 'Zero liability', 'For use after you report loss'],
      ['bell', 'Spend alerts', 'On every transaction'],
      ['bill', 'Pay card bill', 'From any Neom account'],
    ],
    fees: [
      ['Credit card finance charges', '3.6% per month (43.2% p.a.)'],
      ['Late payment fee (balance ₹500 – ₹5,000)', '₹500'],
      ['Late payment fee (balance above ₹5,000)', '₹750 – ₹1,200'],
      ['Cash advance fee', '2.5% (min ₹500)'],
      ['Foreign currency mark-up', '3.5% (1.99% on Signature)'],
      ['Card replacement (lost / damaged)', '₹199 + GST'],
      ['Debit card annual fee (Platinum)', '₹299 + GST'],
    ],
    eligibility: ['Credit cards: salaried, net income ₹25,000 / month or more', 'Credit cards: self-employed, ITR of ₹4 lakh p.a. or more', 'Debit cards: every Neom savings and current account holder'],
    documents: ['PAN card', 'Latest 3 salary slips or 2 years of ITR', 'Address proof'],
    faqs: [
      ['How do I block a lost card?', 'Sign in to net banking → Cards → Report lost / stolen. The card is blocked permanently at once and a replacement is raised. You can also call 1800 266 6366, 24×7.'],
      ['What is the difference between block and report lost?', 'A temporary block can be undone any time. Reporting lost or stolen is permanent and a new card number is issued.'],
      ['Are reward points on dining always 4X?', '*4X applies to the Signature Credit Card on merchants classified as restaurants; other spends earn the base rate.'],
    ],
  },
  loans: {
    title: 'Loans', icon: 'home-loan', crumb: 'Loans',
    lead: 'Transparent rates, no hidden charges, and a decision in principle the same day.',
    figs: [[pct(loan('home').fromBps), 'p.a. home loan from'], [pct(loan('car').fromBps), 'p.a. car loan from'], [pct(loan('personal').fromBps), 'p.a. personal loan from']],
    cta: ['Request a call back', '/contact'],
    loanCards: true,
    calc: 'emi',
    features: [
      ['percent', 'Repo-linked home loans', 'Rate moves with the benchmark'],
      ['rupee', 'Nil prepayment', 'On floating-rate home loans'],
      ['clock', 'Quick decision', 'In-principle approval in 24 hours'],
      ['doc', 'Online statements', 'Interest certificate for tax'],
    ],
    fees: [
      ['Home loan processing fee', loan('home').fee],
      ['Personal loan processing fee', loan('personal').fee],
      ['Car loan processing fee', loan('car').fee],
      ['Prepayment – floating-rate home loan', 'Nil'],
      ['Prepayment – personal loan (after 12 EMIs)', '3% of amount prepaid'],
      ['EMI bounce charge', '₹500 + GST'],
      ['Penal charges', '2% p.a. on overdue amount'],
    ],
    eligibility: ['Indian residents aged 21 – 65', 'Salaried: 2 years of work experience', 'Self-employed: 3 years in business', 'Credit score of 700 or above preferred'],
    documents: ['PAN and Aadhaar', '3 months of salary slips / 2 years of ITR', '6 months of bank statements', 'Property documents (home loan)'],
    faqs: [
      ['How is my home loan rate decided?', 'It is the external benchmark plus a spread based on your credit profile and loan-to-value. The spread stays fixed for the loan; the benchmark is reset quarterly.'],
      ['Can I prepay my home loan?', 'Yes. Floating-rate home loans to individuals have no prepayment charge.'],
      ['Does the EMI calculator show the final rate?', 'No. It is an estimate; the sanction letter states your final rate and EMI.'],
    ],
  },
  deposits: {
    title: 'Fixed & Recurring Deposits', icon: 'deposit', crumb: 'Deposits',
    lead: 'Lock in a fixed rate. Book online in under a minute from ₹10,000.',
    figs: [[pct(fdTop), 'p.a. for 15 months – 2 years'], [pct(fdTop + R.SENIOR_EXTRA_BPS), 'p.a. senior citizens'], ['₹10,000', 'minimum deposit']],
    cta: ['Book an FD online', '/netbanking/login'],
    rateTable: true,
    calc: 'fd',
    features: [
      ['percent', 'Fixed rate', 'Locked for the full tenure'],
      ['refresh', 'Auto-renewal', 'At the prevailing rate'],
      ['rupee', 'Loan against FD', 'Up to 90% of the deposit'],
      ['user', 'Senior citizens', `+${pct(R.SENIOR_EXTRA_BPS)} on every tenure`],
    ],
    fees: [
      ['Minimum deposit', '₹10,000 (FD), ₹500 / month (RD)'],
      ['Tenure', '7 days to 10 years'],
      ['Premature withdrawal penalty', `${pct(R.PREMATURE_PENALTY_BPS)} below the applicable rate`],
      ['Withdrawal within 7 days', 'No interest paid'],
      ['Interest compounding', 'Quarterly (tenures of 181 days and above)'],
      ['TDS', 'As per Income Tax rules; submit Form 15G / 15H'],
    ],
    eligibility: ['Resident individuals, HUFs and firms', 'Senior citizens (60+) get the higher rate', 'Minors through a guardian'],
    documents: ['Existing Neom customers: none for online booking', 'New customers: PAN and address proof'],
    faqs: [
      ['How is premature closure interest worked out?', `At the rate for the period the deposit actually ran, less ${pct(R.PREMATURE_PENALTY_BPS)}, and never above the contracted rate. Deposits closed within 7 days earn no interest.`],
      ['When is interest compounded?', 'Every quarter for cumulative deposits of 181 days or more. Shorter deposits earn simple interest paid at maturity.'],
      ['Can I close an FD online?', 'Yes. Net banking → Deposits → Close early. The proceeds reach your linked account immediately.'],
    ],
  },
  business: {
    title: 'Business Banking', icon: 'building', crumb: 'Business',
    lead: 'Current accounts, collections and working capital for growing businesses.',
    figs: [['₹25,000', 'avg. quarterly balance'], ['₹0', 'online NEFT / RTGS'], ['T+0', 'collection credit']],
    cta: ['Current accounts', '/current-account'],
    features: [
      ['briefcase', 'Current accounts', 'Two variants for every size'],
      ['rupee', 'Working capital', 'Overdraft and cash credit'],
      ['transfer', 'Bulk payments', 'Salaries and vendors'],
      ['doc', 'Trade services', 'Bank guarantees and LCs'],
    ],
    fees: [['Overdraft processing fee', '0.50% + GST'], ['Bank guarantee commission', 'From 1.25% p.a.'], ['Bulk payment file upload', 'Free']],
    eligibility: ['Proprietorships, partnerships, LLPs and companies'],
    documents: ['Entity PAN', 'GST certificate', 'Constitution documents', 'KYC of signatories'],
    faqs: [['Can I apply for an overdraft online?', 'Start the request with your relationship manager; documents can be uploaded through the branch.']],
  },
};

const BRANCH_LIST = [
  { ifsc: 'NEOM0000101', name: 'Bengaluru – MG Road', addr: '14 Residency Road, Bengaluru 560025', phone: '080 4718 6301', locker: true },
  { ifsc: 'NEOM0000108', name: 'Bengaluru – Koramangala', addr: '80 Feet Road, 4th Block, Koramangala, Bengaluru 560034', phone: '080 4718 6308', locker: false },
  { ifsc: 'NEOM0000102', name: 'Mumbai – Fort', addr: '22 Dalal Street, Fort, Mumbai 400001', phone: '022 4718 6302', locker: true },
  { ifsc: 'NEOM0000103', name: 'Hyderabad – Banjara Hills', addr: 'Road No. 1, Banjara Hills, Hyderabad 500034', phone: '040 4718 6303', locker: true },
  { ifsc: 'NEOM0000104', name: 'Kochi – Marine Drive', addr: 'Shanmugham Road, Marine Drive, Kochi 682031', phone: '0484 471 8630', locker: false },
  { ifsc: 'NEOM0000105', name: 'Chennai – T. Nagar', addr: '45 Usman Road, T. Nagar, Chennai 600017', phone: '044 4718 6305', locker: true },
  { ifsc: 'NEOM0000106', name: 'Jaipur – C-Scheme', addr: 'Ashok Marg, C-Scheme, Jaipur 302001', phone: '0141 471 8630', locker: true },
  { ifsc: 'NEOM0000107', name: 'Pune – Baner', addr: 'Baner Road, Baner, Pune 411045', phone: '020 4718 6307', locker: false },
];

module.exports = { NAV, PRODUCTS, BRANCH_LIST };
