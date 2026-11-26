'use strict';
// Helper: print a staff user's current authenticator code (when no phone is at hand).
//   npm run totp -- admin
// Works during enrolment too (reads the pending secret). Local machine only: it reads the DB file.
const db = require('../lib/db');
const totp = require('../lib/totp');

const username = process.argv[2] || 'admin';
const row = db.get().prepare('SELECT username, mfa_enabled, mfa_secret, mfa_pending_secret FROM users WHERE username = ?').get(username);
if (!row) {
  console.error(`No user "${username}". Run npm run seed first.`);
  process.exit(1);
}
const secret = row.mfa_enabled ? row.mfa_secret : row.mfa_pending_secret;
if (!secret) {
  console.log(`${username} has no MFA secret yet: sign in with the password first so the QR enrolment page creates one.`);
  process.exit(0);
}
const left = totp.STEP_SECONDS - (Math.floor(Date.now() / 1000) % totp.STEP_SECONDS);
console.log(`${row.mfa_enabled ? 'Current' : 'Enrolment'} code for ${username}: ${totp.codeAt(secret, totp.currentStep())}  (valid ~${left} s; each code works once)`);
db.close();
