'use strict';
const { test } = require('node:test');
const assert = require('node:assert');
const ids = require('../lib/ids');

function run(name, ctx) {
  const eng = new ids.IdsEngine();
  const alerts = [];
  for (const ev of ids.SCENARIOS[name].build(ctx)) if (ev.kind !== 'note') alerts.push(...eng.process(ev));
  return alerts;
}
const sids = (a) => a.map((x) => x.sid);

test('port scan scenario fires SID 1000001 (T1046) once', () => {
  const a = run('portscan');
  assert.deepStrictEqual(sids(a), [1000001]);
  assert.strictEqual(a[0].mitre_id, 'T1046');
  assert.strictEqual(a[0].block_ip, '203.0.113.66');
});

test('port scan threshold: 9 distinct ports does not alert', () => {
  const eng = new ids.IdsEngine();
  let out = [];
  for (let p = 1; p <= 9; p++) out = out.concat(eng.process({ t: p * 100, kind: 'flow', syn: true, src_ip: '192.0.2.1', dst_ip: '198.51.100.20', dst_port: p }));
  assert.strictEqual(out.length, 0);
});

test('brute force fires 1000002 then success-after-brute-force 1000003 (critical)', () => {
  const a = run('bruteforce');
  assert.deepStrictEqual(sids(a), [1000002, 1000003]);
  assert.strictEqual(a[1].severity, 'critical');
  assert.strictEqual(a[0].mitre_id, 'T1110.001');
});

test('4 failed logins stay below the brute-force threshold', () => {
  const eng = new ids.IdsEngine();
  const out = [];
  for (let k = 0; k < 4; k++) out.push(...eng.process({ t: k * 1000, kind: 'auth', success: false, src_ip: '192.0.2.9', dst_port: 22, target: 'ssh', user: 'root' }));
  assert.strictEqual(out.length, 0);
});

test('credential stuffing (many accounts, one IP) fires 1000004', () => {
  const a = run('stuffing');
  assert.deepStrictEqual(sids(a), [1000004]);
  assert.strictEqual(a[0].mitre_id, 'T1110.004');
});

test('SQLi payloads fire 1000005; benign request does not', () => {
  const a = run('sqli');
  assert.ok(a.length >= 3);
  assert.ok(a.every((x) => x.sid === 1000005 && x.mitre_id === 'T1190'));
  assert.ok(!a.some((x) => x.detail.includes('/products?id=12:')));
});

test('XSS payloads fire 1000006 but the plain review does not', () => {
  const a = run('xss');
  assert.strictEqual(a.length, 2);
  assert.ok(a.every((x) => x.sid === 1000006));
});

test('Mirai: default creds -> telnet alert (critical) + C2 beacon anomaly', () => {
  const dev = { id: 'CAM-03', ip: '10.30.70.13', telnet: 1, default_creds: 1 };
  const a = run('mirai', { device: () => dev });
  assert.ok(sids(a).includes(1000007));
  assert.ok(a.some((x) => x.sid === 1000007 && x.severity === 'critical'));
  const beacon = a.find((x) => x.sid === 1000008);
  assert.ok(beacon, 'beacon detected');
  assert.strictEqual(beacon.block_ip, '198.51.100.99');
});

test('Mirai: rotated credentials -> no compromise, no beacon', () => {
  const a = run('mirai', { device: () => ({ id: 'CAM-03', ip: '10.30.70.13', telnet: 1, default_creds: 0 }) });
  assert.ok(!sids(a).includes(1000008));
  assert.ok(!a.some((x) => x.severity === 'critical'));
});

test('Mirai: firmware with telnet disabled -> nothing to detect', () => {
  const a = run('mirai', { device: () => ({ id: 'CAM-03', ip: '10.30.70.13', telnet: 0, default_creds: 1, firmware: '1.2.3' }) });
  assert.strictEqual(a.length, 0);
});

test('exfiltration volume anomaly fires 1000009 with a z-score, and is not mistaken for a beacon', () => {
  const a = run('exfil');
  assert.deepStrictEqual(sids(a), [1000009]);
  assert.ok(/z = \d/.test(a[0].detail));
  assert.strictEqual(a[0].block_ip, '198.51.100.200');
});

test('impossible travel fires 1000010 (Bengaluru -> São Paulo in 40 min)', () => {
  const a = run('travel');
  assert.deepStrictEqual(sids(a), [1000010]);
  assert.ok(a[0].detail.includes('São Paulo'));
});

test('benign traffic raises no alerts (false-positive check)', () => {
  assert.strictEqual(run('benign').length, 0);
});

test('haversine distance Bengaluru–Mumbai ≈ 840 km', () => {
  const km = ids.haversineKm(ids.GEO.bengaluru, ids.GEO.mumbai);
  assert.ok(km > 800 && km < 880, String(km));
});

test('alert cooldown de-duplicates repeated identical detections', () => {
  const eng = new ids.IdsEngine();
  const ev = { t: 0, kind: 'http', src_ip: '192.0.2.5', target: '/x', payload: "1' OR '1'='1" };
  assert.strictEqual(eng.process(ev).length, 1);
  assert.strictEqual(eng.process({ ...ev, t: 1000 }).length, 0);
});

test('every rule has a MITRE ATT&CK mapping and a response', () => {
  for (const r of ids.RULES) {
    assert.match(r.mitre.id, /^T\d{4}/);
    assert.ok(['block_ip', 'quarantine', 'revoke_sessions'].includes(r.response));
  }
});
