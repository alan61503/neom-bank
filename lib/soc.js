'use strict';
/*
 * soc.js — replays attack-scenario traffic through the IDS engine and pushes
 * traffic, alerts and run summaries onto an in-process event bus that the SOC
 * dashboard streams with Server-Sent Events. Before an event reaches the engine
 * it is checked against SOC dynamic firewall rules and IoT quarantine, so a
 * response action (block IP / quarantine) visibly changes the next replay.
 */
const { EventEmitter } = require('node:events');
const ids = require('./ids');

const bus = new EventEmitter();
bus.setMaxListeners(200);

function deviceRow(db, id) {
  return db.get().prepare('SELECT * FROM iot_devices WHERE id = ?').get(id);
}

function dynamicRows(db) {
  return db.get().prepare('SELECT * FROM fw_dynamic ORDER BY id').all();
}

function insertAlert(db, runId, scenario, a) {
  const info = db.get().prepare(`INSERT INTO alerts (at, run_id, scenario, sid, rule, type, severity, mitre_id, mitre_name, tactic,
    src_ip, dst_ip, target, detail, response, block_ip, device_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
    .run(db.now(), runId, scenario, a.sid, a.rule, a.type, a.severity, a.mitre_id, a.mitre_name, a.tactic,
      a.src_ip, a.dst_ip, a.target, a.detail, a.response, a.block_ip, a.device_id);
  return db.get().prepare('SELECT * FROM alerts WHERE id = ?').get(Number(info.lastInsertRowid));
}

/**
 * Raise a SOC alert from outside the IDS replay (e.g. customer-side events such as a net
 * banking lockout or a large transfer). Inserts into `alerts` and streams it to the SOC
 * monitor (SSE) like any IDS alert.
 * @param {object} db  the lib/db module
 * @param {{scenario?:string, sid?:number, rule:string, severity?:'critical'|'high'|'medium'|'low', type?:string,
 *   mitre_id?:string, mitre_name?:string, tactic?:string, src_ip?:string, dst_ip?:string, target?:string,
 *   detail?:string, response?:string, block_ip?:string, status?:'open'|'acknowledged'|'contained'}} a
 * @returns {object} the inserted alerts row
 */
function raise(db, a) {
  if (!a || !a.rule) throw new Error('raise(): rule is required');
  const row = insertAlert(db, null, a.scenario || 'netbanking', {
    sid: a.sid || 5000001, rule: String(a.rule).slice(0, 200), type: a.type || 'application', severity: a.severity || 'medium',
    mitre_id: a.mitre_id || null, mitre_name: a.mitre_name || null, tactic: a.tactic || null, src_ip: a.src_ip || null,
    dst_ip: a.dst_ip || null, target: a.target || null, detail: a.detail ? String(a.detail).slice(0, 500) : null,
    response: a.response || null, block_ip: a.block_ip || null, device_id: null,
  });
  if (a.status && a.status !== 'open') {
    db.get().prepare('UPDATE alerts SET status = ? WHERE id = ?').run(a.status, row.id);
    row.status = a.status;
  }
  bus.emit('alert', row);
  return row;
}

/** Decide whether containment drops an event before the sensor sees it. */
function containment(ev, blocks, quarantined) {
  const hit = blocks.find((b) => b.ip && (b.ip === ev.src_ip || b.ip === ev.dst_ip));
  if (hit) return `dropped by ${hit.kind === 'quarantine' ? 'quarantine rule' : 'SOC block rule'} for ${hit.ip}`;
  if (ev.device_id && quarantined.has(ev.device_id)) return `${ev.device_id} is in quarantine VLAN 99: no route`;
  return null;
}

/**
 * Launch a scenario. With delayMs = 0 everything runs synchronously (tests);
 * otherwise events are spaced out so the dashboard animates.
 * @returns {Promise<{runId, events, dropped, alerts: object[]}>}
 */
function launch(db, scenarioId, actor, { delayMs = 0 } = {}) {
  const sc = ids.SCENARIOS[scenarioId];
  if (!sc) return Promise.reject(new Error('Unknown scenario'));
  const events = sc.build({ device: (id) => deviceRow(db, id) });
  const runInfo = db.get().prepare('INSERT INTO soc_runs (scenario, actor, started_at) VALUES (?,?,?)').run(scenarioId, actor, db.now());
  const runId = Number(runInfo.lastInsertRowid);
  const engine = new ids.IdsEngine();
  const blocks = dynamicRows(db);
  const quarantined = new Set(db.get().prepare("SELECT id FROM iot_devices WHERE status = 'quarantined'").all().map((r) => r.id));
  const result = { runId, scenario: scenarioId, events: 0, dropped: 0, alerts: [] };
  bus.emit('run', { runId, scenario: scenarioId, title: sc.title, actor, total: events.length, state: 'started' });

  const step = (ev) => {
    result.events += 1;
    if (ev.kind === 'note') {
      bus.emit('traffic', { runId, note: ev.note, contained: true });
      return;
    }
    const why = containment(ev, blocks, quarantined);
    const summary = { runId, kind: ev.kind, src: ev.src_ip, dst: ev.dst_ip, port: ev.dst_port, target: ev.target,
      user: ev.user, success: ev.success, payload: ev.payload ? String(ev.payload).slice(0, 80) : null,
      bytes: ev.bytes_out || null, dropped: !!why, why };
    if (why) {
      result.dropped += 1;
      bus.emit('traffic', summary);
      return;
    }
    bus.emit('traffic', summary);
    for (const a of engine.process(ev)) {
      const row = insertAlert(db, runId, scenarioId, a);
      result.alerts.push(row);
      bus.emit('alert', row);
    }
  };

  const finish = () => {
    db.get().prepare('UPDATE soc_runs SET finished_at = ?, events = ?, dropped = ?, alerts = ? WHERE id = ?')
      .run(db.now(), result.events, result.dropped, result.alerts.length, runId);
    db.audit(actor, 'soc.scenario', `${scenarioId}: ${result.events} events, ${result.dropped} dropped by containment, ${result.alerts.length} alerts`);
    bus.emit('run', { runId, scenario: scenarioId, title: sc.title, state: 'finished', events: result.events,
      dropped: result.dropped, alerts: result.alerts.length });
    return result;
  };

  if (!delayMs) {
    events.forEach(step);
    return Promise.resolve(finish());
  }
  return new Promise((resolve) => {
    let i = 0;
    const tick = () => {
      if (i >= events.length) { resolve(finish()); return; }
      step(events[i]);
      i += 1;
      const t = setTimeout(tick, delayMs);
      if (t.unref) t.unref();
    };
    tick();
  });
}

/** Response: block an IP (adds a dynamic firewall rule) and mark the alert contained. */
function blockIp(db, ip, { actor, reason, alertId = null }) {
  const exists = db.get().prepare("SELECT id FROM fw_dynamic WHERE kind = 'block_ip' AND ip = ?").get(ip);
  if (!exists) {
    db.get().prepare('INSERT INTO fw_dynamic (kind, ip, reason, alert_id, created_by, created_at) VALUES (?,?,?,?,?,?)')
      .run('block_ip', ip, reason || 'SOC emergency block', alertId, actor, db.now());
  }
  if (alertId) {
    db.get().prepare("UPDATE alerts SET status = 'contained', acted_by = ?, acted_at = ?, action_taken = ? WHERE id = ?")
      .run(actor, db.now(), `Blocked ${ip} at the firewall`, alertId);
  }
  db.audit(actor, 'soc.block_ip', `${ip} blocked${alertId ? ` (alert #${alertId})` : ''}${exists ? ' (already blocked)' : ''}`);
  bus.emit('block', { ip, alertId });
  return !exists;
}

function unblock(db, id, actor) {
  const r = db.get().prepare('SELECT * FROM fw_dynamic WHERE id = ?').get(id);
  if (!r) return false;
  db.get().prepare('DELETE FROM fw_dynamic WHERE id = ?').run(id);
  db.audit(actor, 'soc.unblock', `${r.kind} rule for ${r.ip} removed`);
  return true;
}

function setAlertStatus(db, id, status, actor, note) {
  db.get().prepare('UPDATE alerts SET status = ?, acted_by = ?, acted_at = ?, action_taken = ? WHERE id = ?')
    .run(status, actor, db.now(), note, id);
  db.audit(actor, `soc.alert_${status}`, `alert #${id}: ${note}`);
}

module.exports = { raise, bus, launch, blockIp, unblock, setAlertStatus, containment };
