'use strict';
/*
 * crypto.js — field-level AES-256-GCM encryption (encryption at rest) plus
 * scrypt password hashing for the login. Uses only Node's built-in crypto.
 */
const crypto = require('node:crypto');

// --- AES-256-GCM authenticated field encryption -----------------------------
// Data-encryption key derived at start-up. In production this would come from a
// KMS (see report §3.3). Deterministic only across the process lifetime.
const DEMO_KEY = crypto.scryptSync(process.env.NEOM_FIELD_KEY || 'neom-field-encryption-key', 'neom-aes-salt', 32);

/**
 * Encrypt a plaintext field.
 * @param {string} plaintext
 * @param {Buffer} [key]
 * @returns {{ciphertext:string, iv:string, tag:string, alg:string}} hex-encoded
 */
function encryptField(plaintext, key = DEMO_KEY) {
  const iv = crypto.randomBytes(12); // 96-bit nonce recommended for GCM
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    alg: 'aes-256-gcm',
    ciphertext: ct.toString('hex'),
    iv: iv.toString('hex'),
    tag: tag.toString('hex'),
  };
}

/**
 * Decrypt a field. Throws if the auth tag does not verify (tamper detection).
 * @param {{ciphertext:string, iv:string, tag:string}} enc
 * @param {Buffer} [key]
 * @returns {string} plaintext
 */
function decryptField(enc, key = DEMO_KEY) {
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(enc.iv, 'hex'));
  decipher.setAuthTag(Buffer.from(enc.tag, 'hex'));
  const pt = Buffer.concat([
    decipher.update(Buffer.from(enc.ciphertext, 'hex')),
    decipher.final(),
  ]);
  return pt.toString('utf8');
}

/**
 * Attempt to decrypt; returns {ok, plaintext|error} instead of throwing.
 */
function tryDecryptField(enc, key = DEMO_KEY) {
  try {
    return { ok: true, plaintext: decryptField(enc, key) };
  } catch (err) {
    return { ok: false, error: err.message || 'authentication failed' };
  }
}

/** Flip one hex nibble in the ciphertext to simulate tampering. */
function tamper(enc) {
  const chars = enc.ciphertext.split('');
  if (chars.length === 0) return { ...enc };
  const idx = 0;
  const orig = chars[idx];
  // change the first nibble to a different hex digit
  chars[idx] = orig === '0' ? '1' : '0';
  return { ...enc, ciphertext: chars.join('') };
}

// --- scrypt password hashing -------------------------------------------------
/** Hash a password with a random salt. Returns "scrypt$<saltHex>$<hashHex>". */
function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const derived = crypto.scryptSync(String(password), salt, 64);
  return `scrypt$${salt.toString('hex')}$${derived.toString('hex')}`;
}

/** Verify a password against a stored "scrypt$salt$hash" string (constant-time). */
function verifyPassword(password, stored) {
  try {
    const [scheme, saltHex, hashHex] = String(stored).split('$');
    if (scheme !== 'scrypt') return false;
    const salt = Buffer.from(saltHex, 'hex');
    const expected = Buffer.from(hashHex, 'hex');
    const derived = crypto.scryptSync(String(password), salt, expected.length);
    return crypto.timingSafeEqual(expected, derived);
  } catch {
    return false;
  }
}

module.exports = {
  encryptField, decryptField, tryDecryptField, tamper,
  hashPassword, verifyPassword, DEMO_KEY,
};
