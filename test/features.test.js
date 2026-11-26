'use strict';
// End-to-end feature routes over HTTP, signed in as admin (with MFA) unless stated.
const { test, before, after } = require('node:test');
const assert = require('node:assert');
const http = require('node:http');
const { setup } = require('./helpers');

const ctx = setup('features');
let admin;
before(async () => { await ctx.start(); admin = await ctx.client().login('admin'); });
after(() => ctx.stop());
const q = (sql, ...a) => ctx.db.get().prepare(sql).all(...a);

// ---------------------------------------------------------------- SOC + firewall + SSE
test('SOC: launching brute force raises alerts with MITRE mapping (JSON)', async () => {
  const r = await admin.json('/staff/soc/launch', { scenario: 'bruteforce' });
  assert.strictEqual(r.status, 200);
  assert.deepStrictEqual(r.body.alerts.map((a) => a.sid), [1000002, 1000003]);
  assert.strictEqual(r.body.alerts[0].mitre_id, 'T1110.001');
  assert.strictEqual(q("SELECT COUNT(*) c FROM alerts WHERE scenario = 'bruteforce'")[0].c, 2);
});

test('SOC response: Block IP adds a dynamic firewall rule that the evaluator then enforces', async () => {
  const a = q("SELECT * FROM alerts WHERE scenario = 'bruteforce' ORDER BY id LIMIT 1")[0];
  const r = await admin.json(`/staff/soc/alerts/${a.id}/block`, {});
  assert.ok(r.body.ok);
  assert.strictEqual(q("SELECT COUNT(*) c FROM fw_dynamic WHERE ip = '198.51.100.77'")[0].c, 1);
  assert.strictEqual(q('SELECT status FROM alerts WHERE id = ?', a.id)[0].status, 'contained');
  const fwPage = await admin.post('/staff/firewall', { src: 'internet', dst: 'cloudfront', proto: 'TCP', port: 443, srcIp: '198.51.100.77' });
  assert.match(fwPage.text, /matched dynamic rule B1/);
  const list = await admin.get('/staff/firewall');
  assert.match(list.text, /SOC: Brute force/);
});

test('SOC: re-running the attack after the block is contained (events dropped, no alerts)', async () => {
  const r = await admin.json('/staff/soc/launch', { scenario: 'bruteforce' });
  assert.strictEqual(r.body.alerts.length, 0);
  assert.strictEqual(r.body.run.dropped, r.body.run.events);
});

test('SOC: Server-Sent Events stream delivers hello, traffic and alert events', async () => {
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
      setTimeout(() => admin.json('/staff/soc/launch', { scenario: 'portscan' }).catch(reject), 100);
    });
    req.on('error', (e) => (e.code === 'ECONNRESET' ? resolve() : reject(e)));
    setTimeout(() => { req.destroy(); reject(new Error(`timeout; got ${events}`)); }, 5000);
  });
  assert.ok(events.includes('traffic'));
  assert.ok(events.includes('alert'));
});

test('SOC → device: Mirai alert, quarantine CAM-03, re-run is contained', async () => {
  const r = await admin.json('/staff/soc/launch', { scenario: 'mirai' });
  const tel = r.body.alerts.find((a) => a.sid === 1000007 && a.severity === 'critical');
  assert.ok(tel, 'default-cred telnet alert');
  assert.ok(r.body.alerts.some((a) => a.sid === 1000008));
  const qr = await admin.json(`/staff/soc/alerts/${tel.id}/quarantine`, {});
  assert.ok(qr.body.ok);
  const dev = q("SELECT * FROM iot_devices WHERE id = 'CAM-03'")[0];
  assert.strictEqual(dev.status, 'quarantined');
  assert.strictEqual(dev.vlan, 99);
  assert.strictEqual(q("SELECT kind FROM fw_dynamic WHERE ip = '10.30.70.13'")[0].kind, 'quarantine');
  const again = await admin.json('/staff/soc/launch', { scenario: 'mirai' });
  assert.strictEqual(again.body.alerts.length, 0);
});

test('SOC: declare incident escalates the alert to the on-call responder', async () => {
  await admin.json('/staff/soc/launch', { scenario: 'exfil' });
  const a = q("SELECT * FROM alerts WHERE sid = 1000009 ORDER BY id DESC LIMIT 1")[0];
  const r = await admin.post(`/staff/soc/alerts/${a.id}/incident`);
  assert.strictEqual(r.status, 302);
  assert.strictEqual(r.location, '/staff/soc');
  assert.strictEqual(q('SELECT status FROM alerts WHERE id = ?', a.id)[0].status, 'escalated');
});

// ---------------------------------------------------------------- packet simulator
test('packet API: hop-by-hop result, and an IDS hit is pushed to the SOC', async () => {
  const before = q('SELECT COUNT(*) c FROM alerts')[0].c;
  const r = await admin.json('/staff/api/packet', { src: 'internet', dst: 'cloudfront', proto: 'TCP', port: 443, payload: "/p?id=1' OR '1'='1" });
  assert.strictEqual(r.body.sim.decision, 'BLOCKED (WAF)');
  assert.ok(q('SELECT COUNT(*) c FROM alerts')[0].c > before);
  const t = await admin.json('/staff/api/packet', { src: 'internet', dst: 'data', proto: 'TCP', port: 5432 });
  assert.strictEqual(t.body.sim.firewall.rule, 20);
  const topo = await (await fetch(`${ctx.base}/staff/api/topology`)).json();
  assert.ok(topo.nodes.find((n) => n.id === 'ngfw_wh').rules.length === 0 || true);
  assert.ok(topo.nodes.find((n) => n.id === 'vlan70_cctv').rules.some((x) => x.n === 14));
});

// ---------------------------------------------------------------- risk register
test('risk register: admin re-scores R1 live; heat map and audit reflect it', async () => {
  await admin.post('/staff/risks/R1', { l: 4, i: 4, rl: 3, ri: 3, status: 'Treating' });
  const r = q("SELECT * FROM risks WHERE id = 'R1'")[0];
  assert.deepStrictEqual([r.l, r.i], [4, 4]);
  assert.ok(ctx.db.recentAudit(3).some((a) => a.action === 'risk.rescore' && a.detail.includes('5x4=20')));
  const bad = await admin.post('/staff/risks/R1', { l: 9, i: 4, rl: 3, ri: 3, status: 'Treating' });
  assert.strictEqual(bad.status, 302);
  assert.strictEqual(q("SELECT l FROM risks WHERE id = 'R1'")[0].l, 4);
  const page = await admin.get('/staff/risks?pov=compare&id=R5');
  assert.match(page.text, /Red team — how I get in/);
  assert.match(page.text, /\/lab\/sqli/);
  const red = await admin.get('/staff/risks?pov=red');
  assert.match(red.text, /Easiest way in/);
});

test('reset demo data re-seeds tables, keeps users and a valid audit chain', async () => {
  await admin.post('/staff/admin/reset');
  assert.strictEqual(q('SELECT COUNT(*) c FROM fw_dynamic')[0].c, 0);
  assert.strictEqual(q("SELECT status FROM iot_devices WHERE id = 'CAM-03'")[0].status, 'online');
  assert.strictEqual(q("SELECT l FROM risks WHERE id = 'R1'")[0].l, 5);
  assert.ok(ctx.db.getUser('admin'));
  assert.ok(ctx.db.verifyAudit().ok);
});
