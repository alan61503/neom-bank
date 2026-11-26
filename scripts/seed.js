'use strict';
/*
 * seed.js — recreate the database: staff RBAC users (scrypt-hashed; admin and dpo
 * enrol TOTP MFA with a QR code at first sign-in) plus all operational data
 * (lib/demo-seed.js, which also runs the net banking seed). Safe to re-run: the DB file is deleted first.
 */
const fs = require('node:fs');
const db = require('../lib/db');
const { hashPassword } = require('../lib/crypto');

for (const f of [db.DB_PATH, `${db.DB_PATH}-wal`, `${db.DB_PATH}-shm`]) { try { fs.rmSync(f, { force: true }); } catch { /* ignore */ } }

const d = db.get(); // creates tables and seeds the operational data

const USERS = [
  ['admin', 'Priya Raman (CISO)', 'security_admin', 'ChangeMe!Admin1'],
  ['dpo', 'Rahul Menon (Data Protection Officer)', 'privacy_officer', 'ChangeMe!Dpo1'],
  ['viewer', 'Internal Audit (read-only)', 'read_only', 'ChangeMe!View1'],
  // Password-only account; target of the brute-force / lockout run (npm run demo:bruteforce).
  ['analyst', 'Kiran Shetty (SOC analyst)', 'read_only', 'ChangeMe!Analyst1'],
];
const ins = d.prepare('INSERT INTO users (username, display_name, role, password_hash) VALUES (?,?,?,?)');
for (const [u, name, role, pw] of USERS) ins.run(u, name, role, hashPassword(pw));
db.audit('seed', 'seed.complete', `${USERS.length} staff users + operational data`);

console.log('Neom Bank database seeded.');
console.log('  DB:', db.DB_PATH);
console.log('  Staff portal: /staff/login');
console.log('  Staff sign-in accounts:');
for (const [u, , role, pw] of USERS) console.log(`    ${u.padEnd(7)} / ${pw.padEnd(16)} (${role}${role === 'read_only' ? '' : ', TOTP MFA enrolled at first sign-in'})`);
console.log('  Authenticator code without a phone (after the QR page appears):  npm run totp -- admin');
console.log('  Net banking customers: see NETBANKING.md (e.g. 51204471 / Neom@Ananya1)');
db.close();
