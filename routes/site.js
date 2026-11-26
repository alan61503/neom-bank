'use strict';
/* Public website ("/", product pages). Registered before every other route module. */
const view = require('../lib/bank/view');
const rates = require('../lib/bank/rates');
const content = require('../lib/bank/content');

const DOCS = {
  'privacy-policy': {
    title: 'Privacy Policy', updated: '01 Nov 2026',
    sections: [
      ['What we collect', ['Identity and KYC details (name, PAN, address, date of birth)', 'Contact details (mobile, email)', 'Account, card and transaction records', 'Device and sign-in details (IP address, browser) for security']],
      ['Why we use it', ['To open and run your accounts and cards', 'To verify it is you and to prevent fraud', 'To meet legal, tax and reporting obligations', 'To send service and security alerts']],
      ['How we protect it', ['Mobile, email, PAN and address are encrypted at rest (AES-256-GCM)', 'Passwords are stored only as salted scrypt hashes', 'Full card numbers and CVV are never stored by net banking', 'Every customer action is written to a tamper-evident audit log']],
      ['Sharing', 'We share data only where the law requires it, with payment systems needed to complete your instructions, or with your consent. We do not sell customer data.'],
      ['Retention', 'Account records are kept for the period required by law after the relationship ends, then deleted or anonymised.'],
      ['Your rights', ['Access a copy of your personal data', 'Correct inaccurate details (update contact details in net banking)', 'Withdraw consent for marketing at any time', 'Raise a grievance with our Data Protection Officer: privacy@neombank.in']],
    ],
  },
  terms: {
    title: 'Terms & Conditions', updated: '01 Nov 2026',
    sections: [
      ['Net banking access', 'Access requires your Customer ID, password and a one-time code from an authenticator app linked to your profile. Keep all three private. The bank will never ask for them.'],
      ['Your instructions', ['Transfers are executed only after you confirm with a one-time code', 'Instructions confirmed online cannot be recalled once successful', 'NEFT and IMPS credits depend on the beneficiary bank', 'Daily and per-transaction limits apply as shown in net banking']],
      ['New payees', 'Newly added payees must be activated with a one-time code. For the first 24 hours a lower limit of ₹25,000 applies to each new payee.'],
      ['Security', ['Access locks after repeated wrong passwords or codes, for longer each time', 'Sessions end after inactivity and after a maximum duration', 'Report any unauthorised activity immediately to 1800 266 6366']],
      ['Charges', 'Charges are as published on the product pages and in the schedule of charges.'],
      ['Governing law', 'These terms are governed by the laws of India; courts at Bengaluru have jurisdiction.'],
    ],
  },
};

module.exports = function site(app) {
  const render = (res, viewName, data = {}) => res.render(`site/${viewName}`, { ...view.helpers, rates, loanList: rates.LOANS, ...data });
  const featured = rates.FD.find((r) => r.featured);

  app.get('/', (req, res) => {
    const principal = 50000000;
    const days = 456;
    const maturity = rates.maturityPaise(principal, featured.bps, days);
    const steps = [0, 91, 182, 273, 365, 456];
    const vals = steps.map((d) => (d ? rates.maturityPaise(principal, featured.bps, d) : principal));
    const lo = principal; const hi = vals[vals.length - 1];
    const bars = steps.slice(1).map((d, i) => ({ label: i === 4 ? '15 m' : `${(i + 1) * 3} m`, frac: (vals[i + 1] - lo) / (hi - lo) }));
    render(res, 'home', {
      featured, example: { principal, maturity, bars },
      loans: Object.fromEntries(rates.LOANS.map((l) => [l.key, l])),
    });
  });
  app.get('/personal', (req, res) => res.redirect(301, '/'));

  for (const [slug, p] of Object.entries(content.PRODUCTS)) {
    app.get(`/${slug}`, (req, res) => render(res, 'product', { p, segment: slug === 'nri' ? 'nri' : slug === 'business' || slug === 'current-account' ? 'business' : 'personal' }));
  }
  app.get('/rates', (req, res) => render(res, 'rates'));
  app.get('/branches', (req, res) => render(res, 'branches', { branches: content.BRANCH_LIST }));
  app.get('/contact', (req, res) => render(res, 'contact'));
  app.get('/security-centre', (req, res) => render(res, 'security'));
  app.get('/grievance', (req, res) => render(res, 'grievance'));
  app.get('/about', (req, res) => render(res, 'about', { branches: content.BRANCH_LIST }));
  app.get('/privacy-policy', (req, res) => render(res, 'doc', { doc: DOCS['privacy-policy'] }));
  app.get('/terms', (req, res) => render(res, 'doc', { doc: DOCS.terms }));
};
