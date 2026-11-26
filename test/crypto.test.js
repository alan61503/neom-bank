'use strict';
const { test } = require('node:test');
const assert = require('node:assert');
const cr = require('../lib/crypto');

test('AES-256-GCM round-trips a field', () => {
  const plaintext = '14, MG Road, Bengaluru 560001';
  const enc = cr.encryptField(plaintext);
  assert.strictEqual(enc.alg, 'aes-256-gcm');
  assert.match(enc.ciphertext, /^[0-9a-f]+$/);
  assert.strictEqual(enc.iv.length, 24); // 12 bytes hex
  assert.strictEqual(enc.tag.length, 32); // 16 bytes hex
  assert.notStrictEqual(enc.ciphertext, Buffer.from(plaintext).toString('hex'));
  const dec = cr.decryptField(enc);
  assert.strictEqual(dec, plaintext);
});

test('tampered ciphertext fails the GCM auth tag', () => {
  const enc = cr.encryptField('sensitive-value');
  const tampered = cr.tamper(enc);
  assert.notStrictEqual(tampered.ciphertext, enc.ciphertext);
  assert.throws(() => cr.decryptField(tampered));
  const res = cr.tryDecryptField(tampered);
  assert.strictEqual(res.ok, false);
});

test('tampering with the auth tag also fails', () => {
  const enc = cr.encryptField('abc');
  const bad = { ...enc, tag: enc.tag.replace(/^./, (c) => (c === '0' ? '1' : '0')) };
  assert.throws(() => cr.decryptField(bad));
});

test('scrypt password hashing: not plaintext, verifies, rejects wrong', () => {
  const pw = 'ChangeMe!Admin1';
  const stored = cr.hashPassword(pw);
  assert.ok(stored.startsWith('scrypt$'));
  assert.ok(!stored.includes(pw)); // plaintext never embedded
  assert.strictEqual(cr.verifyPassword(pw, stored), true);
  assert.strictEqual(cr.verifyPassword('wrong', stored), false);
});

test('two hashes of the same password differ (random salt)', () => {
  const a = cr.hashPassword('same');
  const b = cr.hashPassword('same');
  assert.notStrictEqual(a, b);
  assert.ok(cr.verifyPassword('same', a) && cr.verifyPassword('same', b));
});
