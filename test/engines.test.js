'use strict';
// Unit tests for the phishing analyzer and neombank.in domain checks (lib/phishing),
// used by the phishing awareness exercise gateway.
const { test } = require('node:test');
const assert = require('node:assert');
const cat = require('../lib/catalog');
const phishing = require('../lib/phishing');

// ---------------------------------------------------------------- phishing
test('phishing analyzer: genuine statement notification is likely-safe', () => {
  const r = phishing.analyse(cat.PHISH_SAMPLES.legit.raw);
  assert.strictEqual(r.verdict, 'likely-safe');
  assert.strictEqual(r.fromCheck.kind, 'trusted');
});

test('phishing analyzer: fake KYC lure flags look-alike, link mismatch, IP link, DMARC fail', () => {
  const r = phishing.analyse(cat.PHISH_SAMPLES.courier.raw);
  assert.strictEqual(r.verdict, 'phishing');
  const titles = r.indicators.map((i) => i.title);
  for (const t of ['Look-alike sender domain', 'Link text does not match its destination', 'Link to a raw IP address', 'DMARC fail', 'Reply-To differs from From']) assert.ok(titles.includes(t), t);
});

test('phishing analyzer: punycode homograph + double-extension HTML attachment', () => {
  const r = phishing.analyse(cat.PHISH_SAMPLES.homograph.raw);
  assert.strictEqual(r.fromCheck.kind, 'homograph');
  assert.ok(r.attachments.some((a) => a.risky && a.double));
  assert.ok(r.score >= 60);
});

test('phishing analyzer: BEC flags display-name spoofing and urgency', () => {
  const r = phishing.analyse(cat.PHISH_SAMPLES.bec.raw);
  const titles = r.indicators.map((i) => i.title);
  assert.ok(titles.includes('Display-name spoofing'));
  assert.ok(titles.includes('Urgency / pressure'));
});

test('domain checks: trusted, subdomain, look-alike, brand-in-domain', () => {
  assert.strictEqual(phishing.domainCheck('neombank.in').kind, 'trusted');
  assert.strictEqual(phishing.domainCheck('mail.neombank.in').kind, 'trusted');
  assert.strictEqual(phishing.domainCheck('neornbank.in').kind, 'lookalike');
  assert.strictEqual(phishing.domainCheck('neom-bank.in').kind, 'lookalike');
  assert.strictEqual(phishing.domainCheck('neombank-support.in').kind, 'brand');
  assert.strictEqual(phishing.domainCheck('freemail.example').kind, 'other');
  assert.strictEqual(phishing.levenshtein('kitten', 'sitting'), 3);
});
