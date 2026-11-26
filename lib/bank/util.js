'use strict';
/*
 * Shared helpers for Neom Bank: money in integer paise, masking, field encryption
 * for customer PII, reference numbers and IST dates.
 */
const crypto = require('node:crypto');
const cr = require('../crypto');

const BANK = {
  name: 'Neom Bank',
  legal: 'Neom Bank Ltd.',
  domain: 'neombank.in',
  city: 'Bengaluru',
  care: '1800 266 6366',
  careAlt: '+91 80 4718 6366',
  careEmail: 'care@neombank.in',
  grievanceEmail: 'grievance@neombank.in',
  headOffice: 'Neom Towers, 14 Residency Road, Bengaluru 560025',
};

// ---------------------------------------------------------------- money
/** "₹1,23,456.78" from integer paise. */
function inr(paise, { sign = false, decimals = 2 } = {}) {
  const n = Number(paise) || 0;
  const neg = n < 0;
  const abs = Math.abs(n);
  const rupees = Math.floor(abs / 100);
  const p = String(abs % 100).padStart(2, '0');
  const s = `₹${rupees.toLocaleString('en-IN')}${decimals ? `.${p}` : ''}`;
  if (neg) return `−${s}`;
  return sign ? `+${s}` : s;
}

/**
 * Parse a rupee amount typed by a customer into integer paise without floats.
 * Accepts "1500", "1,500.5", "1500.50". Throws ValidationError otherwise.
 */
function parseAmount(value, name = 'Amount', { min = 100, max = 1e11 } = {}) {
  const { ValidationError } = require('../security');
  const s = String(value == null ? '' : value).replace(/[,\s₹]/g, '');
  const m = /^(\d{1,10})(?:\.(\d{1,2}))?$/.exec(s);
  if (!m) throw new ValidationError(`${name}: enter an amount in rupees, e.g. 2500 or 2500.50.`);
  const paise = Number(m[1]) * 100 + Number((m[2] || '0').padEnd(2, '0'));
  if (paise < min) throw new ValidationError(`${name} must be at least ${inr(min)}.`);
  if (paise > max) throw new ValidationError(`${name} cannot exceed ${inr(max)}.`);
  return paise;
}

// ---------------------------------------------------------------- masking
const last4 = (s) => String(s || '').slice(-4);
const maskAccount = (no) => `XXXX${last4(no)}`;
const maskCard = (l4) => `XXXX XXXX XXXX ${l4}`;
function maskMobile(m) { const s = String(m || ''); return s.length >= 10 ? `+91 XXXXX X${s.slice(-4)}` : '—'; }
function maskEmail(e) {
  const [u, d] = String(e || '').split('@');
  if (!d) return '—';
  return `${u.slice(0, 2)}${'*'.repeat(Math.max(2, u.length - 2))}@${d}`;
}
const maskPan = (p) => (p ? `XXXXX${String(p).slice(5, 9)}X` : '—');
function maskAddress(a) {
  const s = String(a || '');
  const parts = s.split(',').map((x) => x.trim());
  return parts.length > 2 ? `****, ${parts.slice(-2).join(', ')}` : '****';
}

// ---------------------------------------------------------------- PII at rest (AES-256-GCM)
function seal(plaintext) {
  if (plaintext == null || plaintext === '') return null;
  return JSON.stringify(cr.encryptField(String(plaintext)));
}
function open(sealed) {
  if (!sealed) return '';
  const r = cr.tryDecryptField(JSON.parse(sealed));
  return r.ok ? r.plaintext : '';
}

/** Keyed fingerprint (HMAC-SHA-256) used to recognise a card number without storing it. */
function fingerprint(value) {
  return crypto.createHmac('sha256', cr.DEMO_KEY).update(`fp:${value}`).digest('hex');
}

// ---------------------------------------------------------------- references
function ref(prefix, len = 10) {
  let s = '';
  const bytes = crypto.randomBytes(len);
  for (let i = 0; i < len; i++) s += String(bytes[i] % 10);
  return `${prefix}${s}`;
}
const token = () => crypto.randomBytes(18).toString('base64url');

// ---------------------------------------------------------------- dates (IST)
const IST_MS = 330 * 60000;
/** YYYY-MM-DD of an instant, in IST. */
function istDate(d = new Date()) { return new Date(new Date(d).getTime() + IST_MS).toISOString().slice(0, 10); }
/** Start of the IST calendar day containing d, as an ISO instant. */
function istDayStart(d = new Date()) { return new Date(Date.parse(`${istDate(d)}T00:00:00.000Z`) - IST_MS).toISOString(); }
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
function fmtDate(iso) {
  if (!iso) return '—';
  const d = istDate(iso);
  return `${d.slice(8, 10)} ${MONTHS[Number(d.slice(5, 7)) - 1]} ${d.slice(0, 4)}`;
}
function fmtDateTime(iso) {
  if (!iso) return '—';
  const t = new Date(Date.parse(iso) + IST_MS).toISOString();
  return `${fmtDate(iso)}, ${t.slice(11, 16)} IST`;
}
function fmtTime(iso) { return new Date(Date.parse(iso) + IST_MS).toISOString().slice(11, 16); }

module.exports = {
  BANK, inr, parseAmount,
  last4, maskAccount, maskCard, maskMobile, maskEmail, maskPan, maskAddress,
  seal, open, fingerprint, ref, token,
  istDate, istDayStart, fmtDate, fmtDateTime, fmtTime, MONTHS, IST_MS,
};
