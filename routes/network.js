'use strict';
/*
 * Network & architecture (topology + packet simulator), firewall rule base and the
 * SOC / IDS monitor with Server-Sent Events. Scenario traffic is replayed in-process
 * through the IDS. lib/iot drives the branch-device state used by the Mirai scenario
 * and the SOC quarantine response (there is no standalone device page).
 */
const data = require('../lib/data');
const cat = require('../lib/catalog');
const fw = require('../lib/firewall');
const topo = require('../lib/topology');
const ids = require('../lib/ids');
const soc = require('../lib/soc');
const iot = require('../lib/iot');

const FW_ZONE_IDS = data.FW_ZONES.map((z) => z.id);
const SIM_ZONES = cat.TOPOLOGY.nodes.filter((n) => n.fw).map((n) => ({ id: n.fw, label: `${n.label} (${n.zone})` }));
const SIM_ZONE_IDS = SIM_ZONES.map((z) => z.id);

module.exports = function networkRoutes(app, ctx) {
  const { db, sec } = ctx;
  const q = (sql) => db.get().prepare(sql);

  const dynamic = () => fw.dynamicRules(q('SELECT * FROM fw_dynamic ORDER BY id').all());

  // ---------------------------------------------------------------- IoT helpers (shared with the SOC)
  function device(id) { return q('SELECT * FROM iot_devices WHERE id = ?').get(String(id)); }
  function iotEvent(dev, actor, action, detail) {
    q('INSERT INTO iot_events (at, device_id, actor, action, detail) VALUES (?,?,?,?,?)').run(db.now(), dev.id, actor, action, detail);
    db.audit(actor, `iot.${action}`, `${dev.id}: ${detail}`);
  }
  function quarantine(dev, actor, reason) {
    if (dev.status === 'quarantined') return false;
    q("UPDATE iot_devices SET status = 'quarantined', vlan = ? WHERE id = ?").run(iot.QUARANTINE_VLAN, dev.id);
    if (!q("SELECT id FROM fw_dynamic WHERE kind = 'quarantine' AND ip = ?").get(dev.ip)) {
      q('INSERT INTO fw_dynamic (kind, ip, reason, alert_id, created_by, created_at) VALUES (?,?,?,?,?,?)')
        .run('quarantine', dev.ip, `${dev.id} quarantined: ${reason}`, null, actor, db.now());
    }
    iotEvent(dev, actor, 'quarantine', `moved VLAN ${dev.vlan} -> ${iot.QUARANTINE_VLAN} (${reason}); firewall deny-all rule added`);
    soc.bus.emit('block', { ip: dev.ip, device: dev.id });
    return true;
  }

  // ================================================================ attack map (full attack visualisation)
  const CHAIN_IDS = Object.keys(topo.CHAINS);
  const chainCard = (id) => ({ id, title: topo.CHAINS[id].title, scenario: topo.CHAINS[id].scenario,
    summary: topo.CHAINS[id].summary, deviceId: topo.CHAINS[id].deviceId || null, attackerIp: topo.CHAINS[id].attackerIp });

  // Compute an attack chain's live outcome from real server state (dynamic rules + device state).
  function chainState(id) {
    const c = topo.CHAINS[id];
    const dev = c.deviceId ? device(c.deviceId) : null;
    return topo.attackPath(id, { dynamic: dynamic(), device: dev });
  }

  app.get('/api/attack-path', (req, res) => {
    const id = req.query.chain && CHAIN_IDS.includes(req.query.chain) ? req.query.chain : CHAIN_IDS[0];
    res.json({ ok: true, chain: chainState(id), blocks: q('SELECT * FROM fw_dynamic ORDER BY id').all() });
  });

  // Launch an attack: replays the mapped IDS scenario (raising REAL SOC alerts streamed over
  // /soc/stream) and returns the attack path/impact computed from current server state.
  app.post('/network/attack/launch', ctx.requirePerm('soc.run'), ctx.handle(async (req, res) => {
    const id = sec.v.oneOf(req.body.chain, 'Attack', CHAIN_IDS);
    const scenario = topo.CHAINS[id].scenario;
    const delayMs = ctx.opts.replayDelayMs || 0;
    const p = soc.launch(db, scenario, ctx.actor(req), { delayMs });
    ctx.audit(req, 'net.attack_launch', `${id} (${topo.CHAINS[id].title})`);
    if (!delayMs) {
      const r = await p;
      return res.json({ ok: true, chain: chainState(id), run: { events: r.events, dropped: r.dropped, alerts: r.alerts.length }, alerts: r.alerts });
    }
    p.catch((e) => console.error('attack scenario failed', e));
    if (sec.wantsJson(req)) return res.json({ ok: true, chain: chainState(id), started: scenario });
    ctx.flash(req, 'info', `Launching "${topo.CHAINS[id].title}" — watch the attack trace.`);
    return res.redirect('/staff/network');
  }, '/staff/network'));

  // Apply a defence live: block the source IP, quarantine the device, push a segmentation rule,
  // or release containment. Each changes real state (fw_dynamic row / device state) and the
  // returned attack path shows the diagram + impact contained.
  app.post('/network/defend', ctx.requirePerm('soc.respond'), ctx.handle((req, res) => {
    const id = sec.v.oneOf(req.body.chain, 'Attack', CHAIN_IDS);
    const action = sec.v.oneOf(req.body.action, 'Action', ['block', 'quarantine', 'segment', 'reset']);
    const chain = topo.CHAINS[id];
    const actor = ctx.actor(req);
    let message;
    if (action === 'reset') {
      // release containment this chain installed: delete its block rules and release its device
      for (const r of chain.remediations) {
        if (r.ip) q("DELETE FROM fw_dynamic WHERE kind = 'block_ip' AND ip = ?").run(r.ip);
      }
      if (chain.deviceId) {
        const dev = device(chain.deviceId);
        if (dev && dev.status === 'quarantined') {
          q("UPDATE iot_devices SET status = 'online', vlan = ? WHERE id = ?").run(cat.VLAN_FOR_TYPE[dev.type] || dev.vlan, dev.id);
          q("DELETE FROM fw_dynamic WHERE kind = 'quarantine' AND ip = ?").run(dev.ip);
          iotEvent(dev, actor, 'release', `released from quarantine VLAN ${iot.QUARANTINE_VLAN} back to the branch VLAN`);
        }
      }
      db.audit(actor, 'net.defence_reset', `${id}: containment cleared for re-run`);
      message = 'Containment cleared — re-launch the attack to show it succeed again.';
    } else {
      const spec = chain.remediations.find((r) => r.action === action);
      if (!spec) return reply2(req, res, id, 'That defence does not apply to this attack.');
      if (action === 'quarantine') {
        const dev = device(spec.deviceId);
        if (!dev) return reply2(req, res, id, 'Device not found.');
        quarantine(dev, actor, `Topology containment: ${chain.title}`);
        message = `${dev.id} quarantined to VLAN 99 — isolated, lateral spread stopped. Re-launch: the attack is contained.`;
      } else {
        const added = soc.blockIp(db, spec.ip, { actor, reason: spec.reason || `Topology containment: ${chain.title}` });
        message = added ? `${spec.ip} blocked at the firewall — re-launch the attack to see it dropped.` : `${spec.ip} was already blocked.`;
      }
    }
    return reply2(req, res, id, message);
  }, '/staff/network'));

  function reply2(req, res, id, message) {
    if (sec.wantsJson(req)) return res.json({ ok: true, message, chain: chainState(id), blocks: q('SELECT * FROM fw_dynamic ORDER BY id').all() });
    ctx.flash(req, 'ok', message);
    return res.redirect('/staff/network');
  }

  // ================================================================ topology + packet simulator
  app.get('/network', (req, res) => {
    const devices = q('SELECT id, name, type, ip, vlan, status FROM iot_devices').all();
    res.render('network', { title: 'Network topology', topo: cat.TOPOLOGY, zones: data.ZONES, vlans: data.VLANS,
      simZones: SIM_ZONES, presets: cat.TOPOLOGY.presets, devices, result: null, form: null,
      chains: CHAIN_IDS.map(chainCard), blocks: q('SELECT * FROM fw_dynamic').all() });
  });

  app.get('/api/topology', (req, res) => {
    const devices = q('SELECT id, name, type, ip, vlan, status FROM iot_devices').all();
    const nodes = cat.TOPOLOGY.nodes.map((n) => {
      const zoneInfo = data.ZONES.find((z) => z.zone === n.zone) || null;
      const vlanNo = (n.fw || '').match(/vlan(\d+)/);
      const vlan = vlanNo ? data.VLANS.find((v) => v.vlan === vlanNo[1]) || null : null;
      const rules = data.FIREWALL_RULES.filter((r) => n.fw && (r.src.includes(n.fw) || r.dst.includes(n.fw)))
        .map((r) => ({ n: r.n, action: r.action, text: `${r.srcText} → ${r.dstText} (${r.portText})`, note: r.note }));
      const devs = vlan ? devices.filter((d) => String(d.vlan) === vlan.vlan) : (n.id === 'vlan99_quarantine' ? devices.filter((d) => d.vlan === 99) : []);
      const systems = data.SYSTEMS.filter((s) => s.node === n.id);
      return { ...n, zoneInfo, vlan, rules, devices: devs, systems };
    });
    res.json({ nodes, edges: cat.TOPOLOGY.edges, groups: cat.TOPOLOGY.groups, defaultIp: cat.TOPOLOGY.defaultIp });
  });

  function readFlow(body) {
    const src = sec.v.oneOf(body.src, 'Source zone', SIM_ZONE_IDS);
    const dst = sec.v.oneOf(body.dst, 'Destination zone', SIM_ZONE_IDS);
    const proto = sec.v.oneOf(body.proto || 'TCP', 'Protocol', ['TCP', 'UDP', 'any']);
    const port = sec.v.int(body.port, 'Port', { min: 0, max: 65535 });
    const srcIp = body.srcIp ? sec.v.ipv4(body.srcIp, 'Source IP') : cat.TOPOLOGY.defaultIp[src];
    const dstIp = cat.TOPOLOGY.defaultIp[dst];
    const payload = sec.v.str(body.payload, 'Payload', { max: 300, required: false });
    return { src, dst, proto, port, srcIp, dstIp, payload };
  }

  app.post('/api/packet', ctx.handle((req, res) => {
    const flow = readFlow(req.body);
    const sim = topo.simulate(flow, dynamic());
    // a packet the IDS flags is also visible in the SOC as a live alert
    for (const a of sim.idsAlerts) {
      const info = q(`INSERT INTO alerts (at, scenario, sid, rule, type, severity, mitre_id, mitre_name, tactic, src_ip, dst_ip, target, detail, response, block_ip)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(db.now(), 'packet-sim', a.sid, a.rule, a.type, a.severity, a.mitre_id, a.mitre_name, a.tactic,
        flow.srcIp, flow.dstIp, flow.dst, `${a.detail} (packet trace)`, a.response, flow.srcIp);
      soc.bus.emit('alert', q('SELECT * FROM alerts WHERE id = ?').get(Number(info.lastInsertRowid)));
    }
    ctx.audit(req, 'net.packet_sim', `${flow.src}(${flow.srcIp}) -> ${flow.dst}:${flow.proto}/${flow.port} = ${sim.decision}`);
    res.json({ ok: true, flow, sim });
  }));

  // no-JS fallback for the packet simulator
  app.post('/network/packet', ctx.handle((req, res) => {
    const flow = readFlow(req.body);
    const sim = topo.simulate(flow, dynamic());
    const devices = q('SELECT id, name, type, ip, vlan, status FROM iot_devices').all();
    res.render('network', { title: 'Network topology', topo: cat.TOPOLOGY, zones: data.ZONES, vlans: data.VLANS,
      simZones: SIM_ZONES, presets: cat.TOPOLOGY.presets, devices, result: sim, form: flow,
      chains: CHAIN_IDS.map(chainCard), blocks: q('SELECT * FROM fw_dynamic').all() });
  }, '/staff/network'));

  // ================================================================ firewall rule base + evaluator
  function renderFirewall(res, form, result) {
    res.render('firewall', { title: 'Firewall rules', rules: data.FIREWALL_RULES, dyn: dynamic(), blocks: q('SELECT * FROM fw_dynamic ORDER BY id').all(),
      zones: data.FW_ZONES, form, result });
  }
  app.get('/firewall', (req, res) => renderFirewall(res, null, null));
  app.post('/firewall', ctx.handle((req, res) => {
    const form = {
      src: sec.v.oneOf(req.body.src, 'Source zone', FW_ZONE_IDS.concat(['vlan99_quarantine'])),
      dst: sec.v.oneOf(req.body.dst, 'Destination zone', FW_ZONE_IDS.concat(['vlan99_quarantine'])),
      proto: sec.v.oneOf(req.body.proto || 'TCP', 'Protocol', ['TCP', 'UDP', 'any']),
      port: sec.v.int(req.body.port, 'Port', { min: 0, max: 65535 }),
      srcIp: req.body.srcIp ? sec.v.ipv4(req.body.srcIp, 'Source IP') : '',
    };
    const result = fw.evaluate({ ...form, srcIp: form.srcIp || undefined }, { dynamic: dynamic() });
    renderFirewall(res, form, result);
  }, '/staff/firewall'));

  app.post('/firewall/dynamic/:id/delete', ctx.requirePerm('soc.respond'), (req, res) => {
    const r = q('SELECT * FROM fw_dynamic WHERE id = ?').get(Number(req.params.id));
    if (r && r.kind === 'quarantine') {
      ctx.flash(req, 'err', 'Quarantine rules are removed by releasing the device in Branch & ATM devices.');
      return res.redirect('/staff/firewall');
    }
    if (soc.unblock(db, Number(req.params.id), ctx.actor(req))) ctx.flash(req, 'ok', 'Dynamic block removed.');
    res.redirect(req.body.back === 'soc' ? '/staff/soc' : '/staff/firewall');
  });

  // ================================================================ SOC / IDS
  app.get('/soc', (req, res) => {
    const alerts = q('SELECT * FROM alerts ORDER BY id DESC LIMIT 60').all();
    const sevRows = q('SELECT severity, COUNT(*) n FROM alerts GROUP BY severity').all();
    const sev = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const r of sevRows) sev[r.severity] = r.n;
    const tactics = q('SELECT tactic, COUNT(*) n FROM alerts GROUP BY tactic ORDER BY n DESC').all();
    res.render('soc', { title: 'SOC / IDS monitor', alerts, sev, tactics, rules: ids.RULES, scenarios: ids.SCENARIOS,
      runs: q('SELECT * FROM soc_runs ORDER BY id DESC LIMIT 8').all(), blocks: q('SELECT * FROM fw_dynamic ORDER BY id').all(),
      usecases: data.SIEM_USE_CASES, triage: data.TRIAGE, cam: device('CAM-03') });
  });

  app.get('/api/alerts', (req, res) => {
    res.json({ alerts: q('SELECT * FROM alerts ORDER BY id DESC LIMIT 60').all() });
  });

  // Server-Sent Events: live traffic, alerts, run progress and response actions
  app.get('/soc/stream', (req, res) => {
    res.set({ 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache, no-transform', Connection: 'keep-alive', 'X-Accel-Buffering': 'no' });
    res.flushHeaders();
    const send = (type, payload) => res.write(`event: ${type}\ndata: ${JSON.stringify(payload)}\n\n`);
    send('hello', { at: db.now(), open: q("SELECT COUNT(*) c FROM alerts WHERE status = 'open'").get().c });
    const handlers = {};
    for (const type of ['run', 'traffic', 'alert', 'block']) {
      handlers[type] = (payload) => send(type, payload);
      soc.bus.on(type, handlers[type]);
    }
    const hb = setInterval(() => res.write(`: heartbeat ${Date.now()}\n\n`), 15000);
    if (hb.unref) hb.unref();
    req.on('close', () => {
      clearInterval(hb);
      for (const [type, h] of Object.entries(handlers)) soc.bus.off(type, h);
    });
  });

  app.post('/soc/launch', ctx.requirePerm('soc.run'), ctx.handle(async (req, res) => {
    const id = sec.v.oneOf(req.body.scenario, 'Scenario', Object.keys(ids.SCENARIOS));
    const delayMs = ctx.opts.replayDelayMs || 0;
    const p = soc.launch(db, id, ctx.actor(req), { delayMs });
    if (!delayMs) {
      const r = await p;
      if (sec.wantsJson(req)) return res.json({ ok: true, run: { ...r, alerts: r.alerts.length }, alerts: r.alerts });
      ctx.flash(req, 'ok', `${ids.SCENARIOS[id].title}: ${r.events} events, ${r.dropped} dropped by containment, ${r.alerts.length} alerts.`);
      return res.redirect('/staff/soc');
    }
    p.catch((e) => console.error('scenario failed', e));
    if (sec.wantsJson(req)) return res.json({ ok: true, started: id });
    ctx.flash(req, 'info', `Replaying "${ids.SCENARIOS[id].title}" — watch the live feed.`);
    return res.redirect('/staff/soc');
  }, '/staff/soc'));

  function alertOr404(req, res) {
    const a = q('SELECT * FROM alerts WHERE id = ?').get(Number(req.params.id));
    if (!a) { ctx.flash(req, 'err', 'Alert not found.'); res.redirect('/staff/soc'); }
    return a;
  }
  const reply = (req, res, msg) => {
    if (sec.wantsJson(req)) return res.json({ ok: true, message: msg });
    ctx.flash(req, 'ok', msg);
    return res.redirect('/staff/soc');
  };

  app.post('/soc/alerts/:id/block', ctx.requirePerm('soc.respond'), (req, res) => {
    const a = alertOr404(req, res); if (!a) return;
    if (!a.block_ip) return reply(req, res, 'This alert has no IP to block.');
    const added = soc.blockIp(db, a.block_ip, { actor: ctx.actor(req), reason: `SOC: ${a.rule} (alert #${a.id})`, alertId: a.id });
    return reply(req, res, added ? `Blocked ${a.block_ip}: firewall rule added above rule 1. Re-run the scenario to see it dropped.` : `${a.block_ip} was already blocked; alert marked contained.`);
  });
  app.post('/soc/alerts/:id/ack', ctx.requirePerm('soc.respond'), (req, res) => {
    const a = alertOr404(req, res); if (!a) return;
    soc.setAlertStatus(db, a.id, 'acknowledged', ctx.actor(req), 'Acknowledged by analyst');
    return reply(req, res, `Alert #${a.id} acknowledged.`);
  });
  app.post('/soc/alerts/:id/quarantine', ctx.requirePerm('soc.respond'), (req, res) => {
    const a = alertOr404(req, res); if (!a) return;
    const dev = a.device_id ? device(a.device_id) : null;
    if (!dev) return reply(req, res, 'No IoT device is linked to this alert.');
    quarantine(dev, ctx.actor(req), `SOC alert #${a.id} ${a.rule}`);
    soc.setAlertStatus(db, a.id, 'contained', ctx.actor(req), `${dev.id} quarantined to VLAN 99`);
    return reply(req, res, `${dev.id} quarantined to VLAN 99. Re-run the Mirai scenario: its traffic is now dropped.`);
  });
  app.post('/soc/alerts/:id/revoke', ctx.requirePerm('soc.respond'), (req, res) => {
    const a = alertOr404(req, res); if (!a) return;
    soc.setAlertStatus(db, a.id, 'contained', ctx.actor(req), 'All sessions revoked; MFA re-enrolment forced at the identity provider');
    return reply(req, res, 'Sessions revoked and MFA re-enrolment forced at the identity provider.');
  });
  app.post('/soc/alerts/:id/incident', ctx.requirePerm('soc.respond'), (req, res) => {
    const a = alertOr404(req, res); if (!a) return;
    const ref = `INC-${new Date().getFullYear()}-${String(q("SELECT COUNT(*) c FROM alerts WHERE status = 'escalated'").get().c + 1).padStart(3, '0')}`;
    soc.setAlertStatus(db, a.id, 'escalated', ctx.actor(req), `Escalated to incident ${ref}`);
    ctx.audit(req, 'soc.incident', `${ref} declared from alert #${a.id} (${a.rule})`);
    return reply(req, res, `Incident ${ref} declared: alert #${a.id} escalated and assigned to the on-call responder.`);
  });
  app.post('/soc/clear', ctx.requirePerm('soc.respond'), (req, res) => {
    q("DELETE FROM alerts WHERE scenario != 'history'").run();
    ctx.audit(req, 'soc.clear', 'alert board cleared');
    return reply(req, res, 'Alert board cleared (history kept).');
  });

};
