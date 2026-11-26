'use strict';
const { test } = require('node:test');
const assert = require('node:assert');
const email = require('../lib/email');
const { EMAIL_SAMPLES } = require('../lib/data');

test('parses the strong sample: SPF -all, DKIM key, DMARC p=reject', () => {
  const r = email.analyse(EMAIL_SAMPLES.strong.dns);
  assert.strictEqual(r.spf.present, true);
  assert.strictEqual(r.spf.qualifier, '-');
  assert.strictEqual(r.spf.strong, true);
  assert.strictEqual(r.dkim.present, true);
  assert.strictEqual(r.dkim.hasKey, true);
  assert.strictEqual(r.dkim.selector, 'gw2026');
  assert.strictEqual(r.dmarc.present, true);
  assert.strictEqual(r.dmarc.policy, 'reject');
  assert.strictEqual(r.dmarc.enforced, true);
  assert.strictEqual(r.verdict.level, 'pass');
});

test('parses the weak sample: SPF ~all, DMARC p=none, no DKIM', () => {
  const r = email.analyse(EMAIL_SAMPLES.weak.dns);
  assert.strictEqual(r.spf.qualifier, '~');
  assert.strictEqual(r.spf.strong, false);
  assert.strictEqual(r.dmarc.policy, 'none');
  assert.strictEqual(r.dmarc.enforced, false);
  assert.strictEqual(r.dkim.present, false);
  assert.strictEqual(r.verdict.level, 'warn');
});

test('parses an Authentication-Results spoof header: dmarc=fail', () => {
  const r = email.analyse(EMAIL_SAMPLES.spoofed.dns);
  assert.strictEqual(r.dmarc.present, true);
  assert.strictEqual(r.dmarc.result, 'fail');
  assert.strictEqual(r.verdict.level, 'blocked');
});

test('extracts DMARC policy regardless of surrounding whitespace', () => {
  const rec = '_dmarc TXT "v=DMARC1; p=quarantine; pct=50; rua=mailto:x@neombank.in"';
  const r = email.parseDmarc(rec);
  assert.strictEqual(r.policy, 'quarantine');
  assert.strictEqual(r.pct, '50');
  assert.strictEqual(r.enforced, true);
});

test('reports absence cleanly when no records present', () => {
  const r = email.analyse('nothing useful here');
  assert.strictEqual(r.spf.present, false);
  assert.strictEqual(r.dkim.present, false);
  assert.strictEqual(r.dmarc.present, false);
  assert.strictEqual(r.verdict.level, 'fail');
});
