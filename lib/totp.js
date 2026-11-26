'use strict';
const crypto = require('node:crypto');

/*
 * Time-based one-time passwords (RFC 6238) for multi-factor authentication.
 * Uses the parameters every authenticator app supports (Google Authenticator,
 * Microsoft Authenticator, Authy): HMAC-SHA-1, 6 digits, 30-second steps.
 * SHA-1 is safe here: TOTP uses it inside HMAC, which is not affected by
 * SHA-1's collision weakness.
 */
const STEP_SECONDS = 30;
const DIGITS = 6;
const WINDOW = 1; // accept one step either side to allow for clock drift
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function base32Encode(buf) {
  let bits = 0, value = 0, out = '';
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}

function base32Decode(str) {
  const clean = String(str).toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = 0, value = 0;
  const out = [];
  for (const ch of clean) {
    value = (value << 5) | B32.indexOf(ch);
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

function generateSecret() {
  return base32Encode(crypto.randomBytes(20)); // 160-bit secret, as RFC 4226 recommends
}

function currentStep(nowMs = Date.now()) {
  return Math.floor(nowMs / 1000 / STEP_SECONDS);
}

function codeAt(secret, step) {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(step));
  const h = crypto.createHmac('sha1', base32Decode(secret)).update(msg).digest();
  const offset = h[h.length - 1] & 0x0f;
  const bin = ((h[offset] & 0x7f) << 24) | (h[offset + 1] << 16) | (h[offset + 2] << 8) | h[offset + 3];
  return String(bin % 10 ** DIGITS).padStart(DIGITS, '0');
}

/*
 * Returns the matched time step, or null. A code is refused if its step is not
 * newer than lastStep, so the same code cannot be used twice (replay protection).
 */
function verify(secret, code, lastStep = 0, nowMs = Date.now()) {
  const given = String(code || '').replace(/\s+/g, '');
  if (!/^\d{6}$/.test(given)) return null;
  const now = currentStep(nowMs);
  for (let s = now - WINDOW; s <= now + WINDOW; s++) {
    if (s <= lastStep) continue;
    const expected = codeAt(secret, s);
    if (crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(given))) return s;
  }
  return null;
}

function otpauthUri(secret, username, issuer = 'Neom Bank Staff') {
  const label = encodeURIComponent(`${issuer}:${username}`);
  return `otpauth://totp/${label}?secret=${secret}&issuer=${encodeURIComponent(issuer)}` +
         `&algorithm=SHA1&digits=${DIGITS}&period=${STEP_SECONDS}`;
}

module.exports = { generateSecret, codeAt, currentStep, verify, otpauthUri, base32Encode, base32Decode, STEP_SECONDS };
