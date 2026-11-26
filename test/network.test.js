'use strict';
// Network topology / live attack map: launching a mapped attack raises real SOC alerts,
// the attack path + impact are computed from real server state, and a live defence (block IP /
// quarantine / segmentation) changes a real firewall rule or device row so the re-run is
// contained. Also guards the lib/soc.raise() signature and the firewall/IDS interfaces the
// SQLi lab depends on. Run: node --test --test-timeout=60000 test/network.test.js
const { test, before, after } = require('node:test');
const assert = require('node:assert');
const http = require('node:http');
const { setup } = require('./helpers');

const ctx = setup('network');
const db = ctx.db;
let admin;
before(async () => { await ctx.start(); admin = await ctx.client().login('admin'); });
after(() => ctx.stop());
const q = (sql, ...a) => db.get().prepare(sql).all(...a);

// ---------------------------------------------------------------- pure engine (computed from state)
const topo = require('../lib/topology');
const fw = require('../lib/firewall');
const soc = require('../lib/soc');
const ids = require('../lib/ids');

test('attack chains exist and map to real IDS scenarios', () => {
  const chains = topo.CHAINS;
  assert.deepStrictEqual(Object.keys(chains).sort(), ['lateral_ransom', 'mirai_branch', 'web_to_core']);
  for (const id of Object.keys(chains)) assert.ok(ids.SCENARIOS[chains[id].scenario], `${id} -> real scenario`);
});

test('attackPath: web attack reaches the customer database; blocking the source IP stops it at the edge', () => {
  const base = topo.attackPath('web_to_core', { dynamic: [] });
  assert.strictEqual(base.hops.at(-1).node, 'data');
  assert.strictEqual(base.hops.at(-1).state, 'compromised');
  assert.ok(base.impact.objective.reached);
  assert.strictEqual(base.contained, false);
  // each compromised hop carries a MITRE technique label
  assert.ok(base.impact.compromised.every((c) => c.mitre && c.mitre.id));

  const dyn = fw.dynamicRules([{ id: 1, kind: 'block_ip', ip: '192.0.2.45', reason: 'x' }]);
  const blocked = topo.attackPath('web_to_core', { dynamic: dyn });
  assert.strictEqual(blocked.hops[1].state, 'blocked'); // stopped at the WAF edge
  assert.ok(blocked.hops.slice(2).every((h) => h.state === 'safe'));
  assert.strictEqual(blocked.contained, true);
});

test('attackPath: Mirai compromises CAM-03; quarantine isolates the node (contained)', () => {
  const online = topo.attackPath('mirai_branch', { dynamic: [], device: { id: 'CAM-03', status: 'online', ip: '10.30.70.13' } });
  assert.strictEqual(online.hops.find((h) => h.node === 'vlan70_cctv').state, 'compromised');
  const quar = topo.attackPath('mirai_branch', { dynamic: [], device: { id: 'CAM-03', status: 'quarantined', ip: '10.30.70.13' } });
  assert.strictEqual(quar.hops.find((h) => h.node === 'vlan70_cctv').state, 'contained');
  assert.strictEqual(quar.contained, true);
});

// ---------------------------------------------------------------- HTTP: launch raises real alerts
test('launch (admin) replays the mapped scenario, raising real SOC alerts and returning the path', async () => {
  const r = await admin.json('/staff/network/attack/launch', { chain: 'web_to_core' });
  assert.strictEqual(r.status, 200);
  assert.ok(r.body.ok);
  assert.ok(r.body.run.alerts >= 1, 'scenario produced alerts');
  assert.ok(r.body.alerts.some((a) => a.sid === 1000005), 'SQLi SID raised');
  assert.strictEqual(q("SELECT COUNT(*) c FROM alerts WHERE scenario = 'sqli'")[0].c >= 1, true);
  // path computed from server state
  assert.strictEqual(r.body.chain.hops.at(-1).node, 'data');
  assert.strictEqual(r.body.chain.hops.at(-1).state, 'compromised');
});

test('anonymous cannot launch an attack (RBAC)', async () => {
  const anon = ctx.client();
  const r = await anon.post('/staff/network/attack/launch', { chain: 'web_to_core' });
  assert.strictEqual(r.status, 302);
  assert.strictEqual(r.location, '/staff/login');
});

test('api/attack-path reflects live firewall state', async () => {
  const r = await admin.json('/staff/soc/launch', { scenario: 'portscan' }); // warm an unrelated scenario
  assert.ok(r.body.ok);
  const before = await (await fetch(`${ctx.base}/staff/api/attack-path?chain=web_to_core`)).json();
  assert.strictEqual(before.chain.contained, false);
});

// ---------------------------------------------------------------- defence: block installs a real deny rule; re-run dropped
test('defend block: installs a real firewall deny rule and the attack path + SOC re-run are dropped', async () => {
  const d = await admin.json('/staff/network/defend', { chain: 'web_to_core', action: 'block' });
  assert.ok(d.body.ok);
  // a real fw_dynamic row exists
  assert.strictEqual(q("SELECT COUNT(*) c FROM fw_dynamic WHERE kind = 'block_ip' AND ip = '192.0.2.45'")[0].c, 1);
  // the returned path is now contained at the edge
  assert.strictEqual(d.body.chain.contained, true);
  assert.strictEqual(d.body.chain.hops[1].state, 'blocked');
  // the firewall evaluator enforces it
  const fwPage = await admin.post('/staff/firewall', { src: 'internet', dst: 'cloudfront', proto: 'TCP', port: 443, srcIp: '192.0.2.45' });
  assert.match(fwPage.text, /matched dynamic rule B/);
  // re-launching the IDS scenario: its traffic is dropped by containment
  const re = await admin.json('/staff/network/attack/launch', { chain: 'web_to_core' });
  assert.ok(re.body.run.dropped >= 1, 'some events dropped by containment');
});

test('defend reset: clears the containment rule so the attack can be shown again', async () => {
  const d = await admin.json('/staff/network/defend', { chain: 'web_to_core', action: 'reset' });
  assert.ok(d.body.ok);
  assert.strictEqual(q("SELECT COUNT(*) c FROM fw_dynamic WHERE kind = 'block_ip' AND ip = '192.0.2.45'")[0].c, 0);
  assert.strictEqual(d.body.chain.contained, false);
});

// ---------------------------------------------------------------- defence: quarantine isolates a device and is audited
test('defend quarantine: isolates CAM-03 to VLAN 99, adds a quarantine rule, and is audited', async () => {
  const d = await admin.json('/staff/network/defend', { chain: 'mirai_branch', action: 'quarantine' });
  assert.ok(d.body.ok);
  assert.strictEqual(q("SELECT status FROM iot_devices WHERE id = 'CAM-03'")[0].status, 'quarantined');
  assert.strictEqual(q("SELECT COUNT(*) c FROM fw_dynamic WHERE kind = 'quarantine' AND ip = '10.30.70.13'")[0].c, 1);
  assert.strictEqual(d.body.chain.hops.find((h) => h.node === 'vlan70_cctv').state, 'contained');
  assert.ok(q("SELECT COUNT(*) c FROM audit WHERE action LIKE 'iot.%' OR action LIKE 'net.%'")[0].c >= 1);
  // Mirai re-run is now contained (device in VLAN 99 has no route) — keeps the retained iot.js flow working
  const re = await admin.json('/staff/network/attack/launch', { chain: 'mirai_branch' });
  assert.ok(re.body.run.dropped >= 1, 'Mirai traffic dropped once CAM-03 is quarantined');
  // reset returns the device online for a clean demo
  await admin.json('/staff/network/defend', { chain: 'mirai_branch', action: 'reset' });
  assert.strictEqual(q("SELECT status FROM iot_devices WHERE id = 'CAM-03'")[0].status, 'online');
});

test('defend segment: lateral-movement chain gets a segmentation deny rule that contains it', async () => {
  const d = await admin.json('/staff/network/defend', { chain: 'lateral_ransom', action: 'segment' });
  assert.ok(d.body.ok);
  assert.strictEqual(q("SELECT COUNT(*) c FROM fw_dynamic WHERE kind = 'block_ip' AND ip = '10.20.20.31'")[0].c, 1);
  assert.strictEqual(d.body.chain.contained, true);
  await admin.json('/staff/network/defend', { chain: 'lateral_ransom', action: 'reset' });
});

// ---------------------------------------------------------------- SSE stream emits live events
test('SSE: launching an attack streams live traffic and alert events over /soc/stream', async () => {
  const events = [];
  await new Promise((resolve, reject) => {
    const req = http.get(`${ctx.base}/staff/soc/stream`, { headers: { cookie: admin.cookie } }, (res) => {
      assert.match(res.headers['content-type'], /text\/event-stream/);
      res.setEncoding('utf8');
      let buf = '';
      res.on('data', (chunk) => {
        buf += chunk;
        for (const m of buf.matchAll(/event: (\w+)/g)) if (!events.includes(m[1])) events.push(m[1]);
        if (events.includes('hello') && events.includes('alert')) { req.destroy(); resolve(); }
      });
      setTimeout(() => admin.json('/staff/network/attack/launch', { chain: 'lateral_ransom' }).catch(reject), 100);
    });
    req.on('error', (e) => (e.code === 'ECONNRESET' ? resolve() : reject(e)));
    setTimeout(() => { req.destroy(); reject(new Error(`timeout; got ${events}`)); }, 5000);
  });
  assert.ok(events.includes('traffic'));
  assert.ok(events.includes('alert'));
});

// ---------------------------------------------------------------- interface guards (other code depends on these)
test('GUARD: lib/soc.raise(db, {...}) signature and streaming are unchanged (customer side depends on it)', () => {
  assert.strictEqual(typeof soc.raise, 'function');
  let streamed = null;
  const onAlert = (row) => { streamed = row; };
  soc.bus.on('alert', onAlert);
  const row = soc.raise(db, { rule: 'Net banking lockout', severity: 'high', src_ip: '192.0.2.9', detail: 'guard test' });
  soc.bus.off('alert', onAlert);
  assert.ok(row && row.id, 'returns the inserted row');
  assert.strictEqual(row.rule, 'Net banking lockout');
  assert.strictEqual(row.scenario, 'netbanking');
  assert.ok(streamed && streamed.id === row.id, 'emitted on the SSE bus');
  assert.throws(() => soc.raise(db, {}), /rule is required/);
});

test('GUARD: firewall + IDS interfaces the SQLi lab uses are stable', () => {
  // firewall evaluator shape
  const v = fw.evaluate({ src: 'internet', dst: 'data', proto: 'TCP', port: 5432 }, { dynamic: [] });
  assert.strictEqual(v.action, 'DENY');
  assert.ok('matched' in v && 'isDefault' in v && Array.isArray(v.trace));
  assert.strictEqual(typeof fw.dynamicRules, 'function');
  // IDS engine detects SQLi (the lab fires these)
  const eng = new ids.IdsEngine();
  const out = eng.process({ t: 0, kind: 'http', method: 'GET', src_ip: '192.0.2.45', dst_ip: '198.51.100.20', dst_zone: 'app', target: '/x', dst_port: 443, payload: "/x?id=1' OR '1'='1" });
  assert.ok(out.some((a) => a.sid === 1000005), 'SQLi signature still fires');
  assert.ok(ids.SQLI_RE.test("1' OR '1'='1"));
  // topology simulate() still returns a hop-by-hop trace
  const sim = topo.simulate({ src: 'internet', dst: 'cloudfront', proto: 'TCP', port: 443, srcIp: '203.0.113.50' }, []);
  assert.ok(Array.isArray(sim.hops) && sim.hops.length >= 2);
});
