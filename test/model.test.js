'use strict';
// Unit tests: what-if simulator, topology/packet sim, firewall extensions,
// IoT hygiene + certificates, TOTP, SQLi sandbox isolation, phishing campaign engine.
const { test } = require('node:test');
const assert = require('node:assert');
const data = require('../lib/data');
const cat = require('../lib/catalog');
const risk = require('../lib/risk');
const topo = require('../lib/topology');
const fw = require('../lib/firewall');
const iot = require('../lib/iot');
const totp = require('../lib/totp');
const sqli = require('../lib/sqli');
const phishsim = require('../lib/phishsim');
const rb = require('../lib/redblue');

// ---------------------------------------------------------------- what-if
test('what-if: all controls reproduce the report residual table exactly', () => {
  const r = risk.simulate(data.RISKS, cat.CONTROLS, cat.CONTROLS.map((c) => c.id));
  for (const row of r.rows) {
    const rep = data.RISKS.find((x) => x.id === row.id);
    assert.deepStrictEqual([row.rl, row.ri], [rep.rl, rep.ri], row.id);
  }
  assert.strictEqual(r.bandsAfter.Critical, 0);
});

test('what-if: no controls = inherent risk; Phase 0 alone removes both Critical risks', () => {
  const none = risk.simulate(data.RISKS, cat.CONTROLS, []);
  assert.strictEqual(none.before, none.after);
  assert.strictEqual(none.bandsAfter.Critical, 2);
  const p0 = risk.simulate(data.RISKS, cat.CONTROLS, risk.presets(cat.CONTROLS).p0.ids);
  assert.strictEqual(p0.bandsAfter.Critical, 0);
  assert.ok(p0.after < none.after);
});

test('what-if: residual never drops below 1 and unknown ids are ignored', () => {
  const r = risk.simulate([{ id: 'R1', scenario: 'x', l: 1, i: 1 }], cat.CONTROLS, ['C1', 'C5', 'C10', 'ZZ']);
  assert.deepStrictEqual([r.rows[0].rl, r.rows[0].ri], [1, 1]);
});

test('what-if: control value ranking is sorted by value per effort', () => {
  const v = risk.controlValue(data.RISKS, cat.CONTROLS);
  for (let k = 1; k < v.length; k++) assert.ok(v[k - 1].roi >= v[k].roi);
});

// ---------------------------------------------------------------- firewall extensions + topology
test('firewall group zones: Guest -> Staff VLAN hits rule 10, IoT -> Staff hits rule 16', () => {
  assert.strictEqual(fw.evaluate({ src: 'vlan40_guest', dst: 'vlan10_staff', proto: 'TCP', port: 445 }).matched.n, 10);
  assert.strictEqual(fw.evaluate({ src: 'vlan70_cctv', dst: 'vlan10_staff', proto: 'TCP', port: 445 }).matched.n, 16);
});

test('firewall dynamic rules: a SOC block on an IP denies before rule 1, by source or destination', () => {
  const dyn = fw.dynamicRules([{ kind: 'block_ip', ip: '203.0.113.50', reason: 'test' }]);
  const r = fw.evaluate({ src: 'internet', dst: 'cloudfront', proto: 'TCP', port: 443, srcIp: '203.0.113.50' }, { dynamic: dyn });
  assert.strictEqual(r.action, 'DENY');
  assert.strictEqual(r.matched.n, 'B1');
  assert.strictEqual(fw.evaluate({ src: 'vlan10_staff', dst: 'internet', proto: 'TCP', port: 443, srcIp: '10.20.10.44', dstIp: '203.0.113.50' }, { dynamic: dyn }).matched.n, 'B1');
  assert.strictEqual(fw.evaluate({ src: 'internet', dst: 'cloudfront', proto: 'TCP', port: 443, srcIp: '203.0.113.51' }, { dynamic: dyn }).matched.n, 1);
});

test('topology BFS path: internet -> data goes through the edge, ALB and app tiers', () => {
  assert.deepStrictEqual(topo.path('internet', 'data'), ['internet', 'cloudfront', 'alb', 'app', 'data']);
  assert.deepStrictEqual(topo.path('vlan80_scanners', 'admin_wms'), ['vlan80_scanners', 'ngfw_wh', 'vgw', 'admin_wms']);
});

test('packet sim: NetBanking allowed by rule 1; database from internet dropped at the edge by rule 20', () => {
  const ok = topo.simulate({ src: 'internet', dst: 'cloudfront', proto: 'TCP', port: 443, srcIp: '203.0.113.50' });
  assert.strictEqual(ok.decision, 'ALLOW');
  assert.strictEqual(ok.firewall.rule, 1);
  const deny = topo.simulate({ src: 'internet', dst: 'data', proto: 'TCP', port: 5432, srcIp: '203.0.113.50' });
  assert.strictEqual(deny.decision, 'DENY');
  assert.strictEqual(deny.firewall.rule, 20);
  assert.strictEqual(deny.hops[deny.hops.length - 1].node, 'cloudfront');
});

test('packet sim: SQLi payload blocked by the WAF; IPsec hop shown for scanner -> WMS', () => {
  const s = topo.simulate({ src: 'internet', dst: 'cloudfront', proto: 'TCP', port: 443, srcIp: '192.0.2.45', payload: "/p?id=1' OR '1'='1" });
  assert.strictEqual(s.decision, 'BLOCKED (WAF)');
  assert.ok(s.idsAlerts.some((a) => a.sid === 1000005));
  const t = topo.simulate({ src: 'vlan80_scanners', dst: 'admin_wms', proto: 'TCP', port: 443, srcIp: '10.30.80.17' });
  assert.strictEqual(t.decision, 'ALLOW');
  assert.ok(t.hops.some((h) => h.events.some((e) => /IPsec/.test(e.text))));
});

test('packet sim: branch CCTV to internet denied by rule 14 at the branch NGFW', () => {
  const s = topo.simulate({ src: 'vlan70_cctv', dst: 'internet', proto: 'TCP', port: 48101, srcIp: '10.30.70.13' });
  assert.strictEqual(s.firewall.rule, 14);
  assert.strictEqual(s.hops[s.hops.length - 1].node, 'ngfw_wh');
});

// ---------------------------------------------------------------- IoT
test('IoT assessment flags default creds, telnet and old firmware; a fixed device is clean', () => {
  const now = Date.now();
  const bad = { type: 'camera', vlan: 70, firmware: '1.0.7', latest_firmware: '1.2.3', default_creds: 1, telnet: 1, cert_fingerprint: null, last_seen: new Date(now).toISOString(), status: 'online' };
  const a = iot.assess(bad, now);
  assert.ok(a.findings.some((f) => f.sev === 'critical'));
  assert.strictEqual(a.level, 'poor');
  const good = { ...bad, firmware: '1.2.3', default_creds: 0, telnet: 0, cert_fingerprint: 'x', cert_expires: new Date(now + 1e9).toISOString() };
  assert.strictEqual(iot.assess(good, now).hygiene, 100);
  assert.ok(iot.semverLt('1.0.7', '1.2.3') && !iot.semverLt('2.0.0', '1.9.9'));
});

test('IoT device identity: CA-signed claim verifies; altered claim fails', () => {
  const ca = iot.newCaKeyPair();
  const c = iot.issueCertificate({ id: 'CAM-03' }, ca.privatePem);
  assert.ok(iot.verifyCertificate(c.claim, c.signature, ca.publicPem));
  assert.ok(!iot.verifyCertificate({ ...c.claim, cn: 'evil.devices.neombank.in' }, c.signature, ca.publicPem));
  assert.match(c.claim.spki_sha256, /^[0-9a-f]{64}$/);
});

// ---------------------------------------------------------------- TOTP
test('TOTP: RFC 6238 SHA-1 test vector (T=59 s -> 94287082, 6 digits = 287082)', () => {
  const secret = totp.base32Encode(Buffer.from('12345678901234567890'));
  assert.strictEqual(totp.codeAt(secret, 1), '287082');
});

test('TOTP: verify accepts the current code once and refuses replay of the same step', () => {
  const s = totp.generateSecret();
  const step = totp.currentStep();
  const ok = totp.verify(s, totp.codeAt(s, step), 0);
  assert.strictEqual(ok, step);
  assert.strictEqual(totp.verify(s, totp.codeAt(s, step), step), null);
  assert.strictEqual(totp.verify(s, '12345', 0), null);
});

// ---------------------------------------------------------------- SQLi sandbox
test('SQLi test range is isolated: only its own tables exist', () => {
  assert.deepStrictEqual(sqli.tables(), ['branches', 'customers', 'nb_users', 'transactions']);
  const r = sqli.vulnerable.search("' UNION SELECT 1, name, sql, 0 FROM sqlite_master --");
  const names = r.rows.map((x) => x.name);
  assert.ok(!names.includes('users') && !names.includes('audit'), 'console tables are not reachable');
});

test('SQLi vulnerable build leaks; patched build blocks every payload', () => {
  sqli.reset();
  const run = (impl, p) => (p.endpoint === 'login' ? impl.login(p.value, 'anything') : impl[p.endpoint](p.value));
  const union = run(sqli.vulnerable, sqli.PAYLOADS.find((p) => p.id === 'union'));
  assert.ok(union.rows.some((r) => /asha\.menon@gmail\.com/.test(JSON.stringify(r))));
  assert.ok(run(sqli.vulnerable, sqli.PAYLOADS.find((p) => p.id === 'bypass')).loggedIn);
  assert.ok(run(sqli.vulnerable, sqli.PAYLOADS.find((p) => p.id === 'error')).error);
  for (const p of sqli.PAYLOADS) {
    const r = run(sqli.patched, p);
    const txt = JSON.stringify(r.rows);
    assert.ok(!/@|CREATE TABLE|UNRELEASED|INTERNAL|[0-9a-f]{64}/.test(txt), `patched leaked on ${p.id}`);
    assert.ok(!r.loggedIn, `patched login bypass on ${p.id}`);
    assert.ok(r.rows.length <= 1, `patched returned many rows on ${p.id}`);
    assert.ok(!r.error || !/token|syntax|SQL/i.test(r.error), `patched leaked DB error on ${p.id}`);
  }
  assert.strictEqual(sqli.patched.search('Bengaluru').rows.length, 3, 'normal locator search still works');
  assert.strictEqual(sqli.patched.track('NBTXN-1001').rows.length, 1, 'normal transaction lookup still works');
});

test('SQLi stacked query never executes DROP', () => {
  sqli.vulnerable.search("'; DROP TABLE branches; --");
  assert.ok(sqli.tables().includes('branches'));
});

// ---------------------------------------------------------------- phishing campaign engine
test('phishing campaign: controls OFF delivers; ON rejects exact spoof and quarantines look-alikes', () => {
  const look = phishsim.buildRaw({ template: 'password', domainKey: 'lookalike', linkHref: 'https://login.neornbank.in/sso' });
  assert.strictEqual(phishsim.defend(look.raw, false).decision, 'delivered');
  assert.strictEqual(phishsim.defend(look.raw, true).decision, 'quarantined');
  const spoof = phishsim.buildRaw({ template: 'invoice', domainKey: 'spoof', linkHref: 'https://login.neombank.in/sso' });
  const d = phishsim.defend(spoof.raw, true);
  assert.strictEqual(d.decision, 'rejected');
  assert.strictEqual(d.auth.dmarc.result, 'fail');
  assert.ok(phishsim.defend(look.raw, true).banners.some((b) => /EXTERNAL/.test(b)));
});

test('phishing campaign funnel computes rates', () => {
  const f = phishsim.funnel([{ folder: 'inbox', opened_at: 1, clicked_at: 1, submitted_at: 1 }, { folder: 'inbox', opened_at: 1, reported_at: 1 }, { folder: 'quarantine' }, { folder: 'inbox' }]);
  assert.strictEqual(f.sent, 4);
  assert.deepStrictEqual([f.delivered, f.quarantined, f.opened, f.clicked, f.submitted, f.reported], [3, 1, 2, 1, 1, 1]);
  assert.strictEqual(f.rates.clicked, 25);
});

test('red/blue POV covers every report risk; easiest way in is ranked', () => {
  for (const r of data.RISKS) {
    assert.ok(rb.RED[r.id] && rb.RED[r.id].path.length >= 3 && rb.RED[r.id].mitre.length, r.id);
    assert.ok(rb.BLUE[r.id], r.id);
  }
  assert.ok(rb.easeOfEntry('R1') > rb.easeOfEntry('R11'));
});
