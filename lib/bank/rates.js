'use strict';
/*
 * Published interest rates (one source of truth for the website, the FD booking
 * screen and the maturity calculation) and fixed-deposit maths.
 * Rates are basis points per annum (725 = 7.25% p.a.).
 */
const EFFECTIVE = '01 Nov 2026';

const SAVINGS = [
  { slab: 'Balance up to ₹10 lakh', bps: 275 },
  { slab: 'Balance above ₹10 lakh', bps: 325 },
];

// Domestic term deposits below ₹3 crore. minDays inclusive, maxDays inclusive.
const FD = [
  { label: '7 – 45 days', minDays: 7, maxDays: 45, bps: 350 },
  { label: '46 – 90 days', minDays: 46, maxDays: 90, bps: 450 },
  { label: '91 – 180 days', minDays: 91, maxDays: 180, bps: 525 },
  { label: '181 days – < 1 year', minDays: 181, maxDays: 364, bps: 600 },
  { label: '1 year – < 15 months', minDays: 365, maxDays: 455, bps: 680 },
  { label: '15 months – < 2 years', minDays: 456, maxDays: 729, bps: 725, featured: true },
  { label: '2 – 3 years', minDays: 730, maxDays: 1095, bps: 710 },
  { label: '3 – 5 years', minDays: 1096, maxDays: 1825, bps: 690 },
  { label: '5 – 10 years', minDays: 1826, maxDays: 3650, bps: 650 },
];
const SENIOR_EXTRA_BPS = 50;
const PREMATURE_PENALTY_BPS = 100;

const LOANS = [
  { key: 'home', name: 'Home Loan', fromBps: 855, toBps: 1025, maxTenureYears: 30, fee: '0.35% (max ₹10,000) + GST' },
  { key: 'personal', name: 'Personal Loan', fromBps: 1075, toBps: 1850, maxTenureYears: 6, fee: 'Up to 2% + GST' },
  { key: 'car', name: 'Car Loan', fromBps: 910, toBps: 1150, maxTenureYears: 7, fee: '₹4,999 + GST' },
  { key: 'gold', name: 'Gold Loan', fromBps: 925, toBps: 1300, maxTenureYears: 1, fee: '0.50% + GST' },
];

const TENURES = [
  { days: 30, label: '30 days' }, { days: 91, label: '91 days' }, { days: 180, label: '180 days' },
  { days: 270, label: '270 days' }, { days: 365, label: '1 year' }, { days: 456, label: '15 months' },
  { days: 550, label: '18 months' }, { days: 730, label: '2 years' }, { days: 1095, label: '3 years' },
  { days: 1825, label: '5 years' },
];

const pct = (bps) => `${(bps / 100).toFixed(2)}%`;

function fdSlab(days) { return FD.find((r) => days >= r.minDays && days <= r.maxDays) || null; }
function fdRateBps(days, senior = false) {
  const s = fdSlab(days);
  if (!s) return null;
  return s.bps + (senior ? SENIOR_EXTRA_BPS : 0);
}

/**
 * Maturity value in paise (floored). Terms under 181 days earn simple interest;
 * 181 days and longer compound quarterly (cumulative / reinvestment deposit).
 */
function maturityPaise(principal, bps, days) {
  const r = bps / 10000;
  if (days < 181) return Math.floor(principal * (1 + (r * days) / 365));
  return Math.floor(principal * (1 + r / 4) ** ((4 * days) / 365));
}

/**
 * Premature closure: interest at the card rate for the period actually run,
 * less the penalty, never above the contracted rate. No interest under 7 days.
 */
function prematureQuote(fd, nowMs = Date.now(), senior = false) {
  const heldDays = Math.max(0, Math.floor((nowMs - Date.parse(fd.opened_at)) / 86400000));
  let bps = 0;
  if (heldDays >= 7) {
    const card = fdRateBps(heldDays, senior) || fd.rate_bps;
    bps = Math.max(0, Math.min(card, fd.rate_bps) - PREMATURE_PENALTY_BPS);
  }
  const payout = bps ? maturityPaise(fd.principal_paise, bps, heldDays) : fd.principal_paise;
  return { heldDays, bps, payout, interest: payout - fd.principal_paise, penaltyBps: PREMATURE_PENALTY_BPS };
}

/** Equated monthly instalment in rupees (for the site calculator and tests). */
function emi(principal, annualBps, months) {
  const r = annualBps / 10000 / 12;
  if (!r) return principal / months;
  return (principal * r * (1 + r) ** months) / ((1 + r) ** months - 1);
}

module.exports = {
  EFFECTIVE, SAVINGS, FD, LOANS, TENURES, SENIOR_EXTRA_BPS, PREMATURE_PENALTY_BPS,
  pct, fdSlab, fdRateBps, maturityPaise, prematureQuote, emi,
};
