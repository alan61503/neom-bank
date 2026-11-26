'use strict';
/*
 * iot.js — branch & ATM device hygiene and secure device management (Ch10,
 * report §3.4). Assesses each device against NISTIR 8259A / ETSI EN 303 645
 * baseline provisions (no default passwords, updates, secure communication,
 * identity), and implements the management actions: rotate credentials, push
 * firmware, enrol a CA-signed device identity, quarantine / release.
 * Device state is held in SQLite; management actions update that record.
 */
const crypto = require('node:crypto');
const { VLAN_FOR_TYPE } = require('./catalog');

const QUARANTINE_VLAN = 99;

function semverLt(a, b) {
  const pa = String(a).split('.').map(Number);
  const pb = String(b).split('.').map(Number);
  for (let i = 0; i < 3; i++) {
    if ((pa[i] || 0) < (pb[i] || 0)) return true;
    if ((pa[i] || 0) > (pb[i] || 0)) return false;
  }
  return false;
}

/** Assess one device. Returns {findings[], hygiene (0-100), level}. */
function assess(d, now = Date.now()) {
  const f = [];
  const add = (sev, title, ref, fix) => f.push({ sev, title, ref, fix });
  if (d.default_creds) add('critical', 'Vendor default credentials still active', 'ETSI EN 303 645 §5.1', 'rotate');
  if (d.telnet) add('high', 'Telnet service enabled (cleartext, Mirai target)', 'NISTIR 8259A: secure config', 'firmware');
  if (semverLt(d.firmware, d.latest_firmware)) add('high', `Firmware ${d.firmware} is behind ${d.latest_firmware}`, 'ETSI §5.3 software updates', 'firmware');
  if (!d.cert_fingerprint) add('medium', 'No certificate identity (cannot use EAP-TLS / mutual TLS)', 'NISTIR 8259A: device identity', 'cert');
  else if (d.cert_expires && Date.parse(d.cert_expires) < now) add('medium', 'Device certificate expired', 'PKI lifecycle', 'cert');
  const seenH = d.last_seen ? (now - Date.parse(d.last_seen)) / 3600000 : Infinity;
  if (seenH > 24) add('low', `Not seen for ${Math.round(seenH)} h (lost or powered off?)`, 'Inventory reconciliation', null);
  if (d.status !== 'quarantined' && VLAN_FOR_TYPE[d.type] && d.vlan !== VLAN_FOR_TYPE[d.type]) add('high', `On VLAN ${d.vlan}, expected ${VLAN_FOR_TYPE[d.type]}`, 'Segmentation', null);
  const penalty = { critical: 40, high: 20, medium: 10, low: 5 };
  const hygiene = Math.max(0, 100 - f.reduce((a, x) => a + penalty[x.sev], 0));
  const level = hygiene >= 85 ? 'good' : hygiene >= 60 ? 'fair' : 'poor';
  return { findings: f, hygiene, level, seenHours: Number.isFinite(seenH) ? Math.round(seenH) : null };
}

/** New random device credential (would be stored in the password vault; we keep only a reference + hash). */
function newCredential() {
  const secret = crypto.randomBytes(18).toString('base64url');
  return { secret, hash: crypto.createHash('sha256').update(secret).digest('hex') };
}

// ---------------------------------------------------------------- private device CA for device identity
function newCaKeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  return {
    publicPem: publicKey.export({ type: 'spki', format: 'pem' }),
    privatePem: privateKey.export({ type: 'pkcs8', format: 'pem' }),
  };
}

/**
 * Enrol a device: it generates its own P-256 key pair (private key never leaves the device),
 * and the Neom Bank device CA signs a certificate-like claim binding the device ID to its public key.
 */
function issueCertificate(device, caPrivatePem, now = new Date()) {
  const { publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  const fingerprint = crypto.createHash('sha256').update(spki).digest('hex');
  const expires = new Date(now.getTime() + 365 * 86400000).toISOString();
  const claim = {
    cn: `${device.id.toLowerCase()}.devices.neombank.in`, serial: crypto.randomBytes(8).toString('hex'),
    issuer: 'Neom Bank Branch Device CA', notBefore: now.toISOString(), notAfter: expires,
    spki_sha256: fingerprint,
  };
  const signature = crypto.sign(null, Buffer.from(JSON.stringify(claim)), caPrivatePem).toString('base64');
  return { claim, signature };
}

function verifyCertificate(claim, signature, caPublicPem) {
  try {
    return crypto.verify(null, Buffer.from(JSON.stringify(claim)), caPublicPem, Buffer.from(signature, 'base64'));
  } catch { return false; }
}

module.exports = { assess, semverLt, newCredential, newCaKeyPair, issueCertificate, verifyCertificate, QUARANTINE_VLAN };
