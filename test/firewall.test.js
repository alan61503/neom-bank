'use strict';
const { test } = require('node:test');
const assert = require('node:assert');
const fw = require('../lib/firewall');
const { FIREWALL_RULES } = require('../lib/data');

test('allows public NetBanking traffic via rule 1 (Internet -> CloudFront 443)', () => {
  const r = fw.evaluate({ src: 'internet', dst: 'cloudfront', proto: 'TCP', port: 443 });
  assert.strictEqual(r.action, 'ALLOW');
  assert.strictEqual(r.matched.n, 1);
  assert.strictEqual(r.isDefault, false);
});

test('allows app -> RDS on 5432 via rule 4', () => {
  const r = fw.evaluate({ src: 'app', dst: 'data', proto: 'TCP', port: 5432 });
  assert.strictEqual(r.action, 'ALLOW');
  assert.strictEqual(r.matched.n, 4);
});

test('explicit DENY: CCTV VLAN -> Internet matches rule 14', () => {
  const r = fw.evaluate({ src: 'vlan70_cctv', dst: 'internet', proto: 'TCP', port: 443 });
  assert.strictEqual(r.action, 'DENY');
  assert.strictEqual(r.matched.n, 14);
  assert.strictEqual(r.isDefault, false);
});

test('explicit DENY: IoT -> office/WMS lateral movement matches rule 16', () => {
  const r = fw.evaluate({ src: 'vlan80_scanners', dst: 'office_wms_vlans', proto: 'TCP', port: 445 });
  assert.strictEqual(r.action, 'DENY');
  assert.strictEqual(r.matched.n, 16);
});

test('unmatched traffic falls through to the DEFAULT-DENY (rule 20)', () => {
  // Internet trying to reach the database directly: no explicit allow exists.
  const r = fw.evaluate({ src: 'internet', dst: 'data', proto: 'TCP', port: 5432 });
  assert.strictEqual(r.action, 'DENY');
  assert.strictEqual(r.matched.n, 20);
  assert.strictEqual(r.isDefault, true);
});

test('wrong port on an otherwise-allowed path falls through to default deny', () => {
  // CloudFront -> ALB is allowed only on 443; 8080 is not permitted.
  const r = fw.evaluate({ src: 'cloudfront', dst: 'alb', proto: 'TCP', port: 8080 });
  assert.strictEqual(r.action, 'DENY');
  assert.strictEqual(r.matched.n, 20);
});

test('per-protocol ports: rule 17 allows UDP 123 and TCP/UDP 53, but not TCP 123', () => {
  assert.strictEqual(fw.evaluate({ src: 'vlan10_staff', dst: 'ntp_dns', proto: 'UDP', port: 123 }).matched.n, 17);
  assert.strictEqual(fw.evaluate({ src: 'vlan10_staff', dst: 'ntp_dns', proto: 'TCP', port: 53 }).matched.n, 17);
  assert.strictEqual(fw.evaluate({ src: 'vlan10_staff', dst: 'ntp_dns', proto: 'TCP', port: 123 }).matched.n, 20);
  assert.strictEqual(fw.evaluate({ src: 'vlan40_guest', dst: 'internet', proto: 'UDP', port: 53 }).matched.n, 11);
});

test('rule base ends with a catch-all default-deny', () => {
  const last = FIREWALL_RULES[FIREWALL_RULES.length - 1];
  assert.strictEqual(last.action, 'DENY');
  assert.strictEqual(last.isDefault, true);
  assert.deepStrictEqual(last.src, ['any']);
  assert.deepStrictEqual(last.dst, ['any']);
});

test('evaluation is first-match: trace stops at the matched rule', () => {
  const r = fw.evaluate({ src: 'internet', dst: 'cloudfront', proto: 'TCP', port: 443 });
  const last = r.trace[r.trace.length - 1];
  assert.strictEqual(last.n, 1);
  assert.ok(last.hit);
});
