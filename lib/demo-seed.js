'use strict';
/*
 * demo-seed.js — (re)populates every operational table of the staff portal. Users
 * are NOT touched here (scripts/seed.js creates them), so a data reset keeps logins and MFA.
 */
const data = require('./data');
const cat = require('./catalog');
const iot = require('./iot');

const MIN = 60000;

function iso(msAgo) { return new Date(Date.now() - msAgo).toISOString(); }

function caKeys(db) {
  let pub = db.setting('iot.ca.public');
  let priv = db.setting('iot.ca.private');
  if (!pub || !priv) {
    const k = iot.newCaKeyPair();
    db.setSetting('iot.ca.public', k.publicPem);
    db.setSetting('iot.ca.private', k.privatePem);
    pub = k.publicPem; priv = k.privatePem;
  }
  return { pub, priv };
}

function seedDemo(db) {
  const d = db.get();

  // ---- risks (report §2)
  const insRisk = d.prepare('INSERT INTO risks (id, scenario, vuln, assets, l, i, controls, rl, ri, owner, status, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)');
  const owners = { R1: 'CISO', R2: 'Cloud platform lead', R3: 'Head of Digital Banking', R4: 'Head of Fraud Risk', R5: 'Head of Digital Banking', R6: 'Vendor risk',
    R7: 'DPO', R8: 'Head of Branch Operations', R9: 'IT infrastructure lead', R10: 'Head of Digital Banking', R11: 'Head of Fraud Risk', R12: 'Head of Cards' };
  for (const r of data.RISKS) insRisk.run(r.id, r.scenario, r.vuln, r.assets, r.l, r.i, r.controls, r.rl, r.ri, owners[r.id] || 'CISO', 'Treating', db.now());

  // ---- branch & ATM devices
  const ca = caKeys(db);
  const insDev = d.prepare(`INSERT INTO iot_devices (id, name, type, vlan, home_vlan, ip, mac, model, location, firmware, latest_firmware,
    default_creds, telnet, cred_ref, cred_hash, cert_cn, cert_serial, cert_fingerprint, cert_expires, cert_sig, cert_claim, last_seen, status)
    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`);
  for (const dv of cat.IOT_DEVICES) {
    let cert = { claim: null, signature: null };
    if (dv.has_cert) cert = iot.issueCertificate(dv, ca.priv);
    const cred = dv.default_creds ? null : iot.newCredential();
    insDev.run(dv.id, dv.name, dv.type, dv.vlan, dv.vlan, dv.ip, dv.mac, dv.model, dv.location, dv.firmware, dv.latest_firmware,
      dv.default_creds, dv.telnet, cred ? `vault://branch-devices/${dv.id}` : null, cred ? cred.hash : null,
      cert.claim ? cert.claim.cn : null, cert.claim ? cert.claim.serial : null, cert.claim ? cert.claim.spki_sha256 : null,
      cert.claim ? cert.claim.notAfter : null, cert.signature, cert.claim ? JSON.stringify(cert.claim) : null,
      iso(dv.last_seen_min * MIN), dv.last_seen_min > 1440 ? 'offline' : 'online');
  }

  // ---- earlier alerts (already handled) so charts have history
  const insA = d.prepare(`INSERT INTO alerts (at, run_id, scenario, sid, rule, type, severity, mitre_id, mitre_name, tactic, src_ip, dst_ip, target,
    detail, response, block_ip, device_id, status, acted_by, acted_at, action_taken) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`);
  insA.run(iso(9 * 3600000), null, 'history', 1000001, 'Port scan (TCP sweep)', 'signature', 'medium', 'T1046', 'Network Service Discovery', 'Discovery',
    '192.0.2.200', '198.51.100.20', 'NetBanking edge', '14 distinct ports probed', 'block_ip', '192.0.2.200', null, 'acknowledged', 'soc.l1', iso(8.9 * 3600000), 'Acknowledged: WAF already dropping');
  insA.run(iso(5 * 3600000), null, 'history', 1000005, 'SQL injection in HTTP request', 'signature', 'high', 'T1190', 'Exploit Public-Facing Application', 'Initial Access',
    '192.0.2.201', '198.51.100.20', '/netbanking/statements', "SQLi pattern in GET /netbanking/statements: id=5' OR '1'='1", 'block_ip', '192.0.2.201', null, 'acknowledged', 'soc.l1', iso(4.9 * 3600000), 'Blocked by WAF (403)');

  // ---- phishing awareness exercise: staff directory and a few genuine internal mails
  const rb = require('./redblue');
  const phishsim = require('./phishsim');
  const insE = d.prepare('INSERT INTO employees (id, name, email, department) VALUES (?,?,?,?)');
  const insM = d.prepare(`INSERT INTO phish_messages (campaign_id, employee_id, token, folder, from_name, from_addr, subject, body, link_text, delivered_at)
    VALUES (NULL,?,?,?,?,?,?,?,NULL,?)`);
  for (const e of rb.EMPLOYEES) {
    insE.run(e.id, e.name, e.email, e.department);
    rb.INBOX_SEED.forEach((m, k) => insM.run(e.id, phishsim.token(), 'inbox', m.from_name, m.from_addr, m.subject, m.body, iso((k + 1) * 7 * 3600000)));
  }

  // ---- net banking customers, accounts, ledger history, cards, billers, deposits
  require('./bank/seed').seed(db);
}

module.exports = { seedDemo };
