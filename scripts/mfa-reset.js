'use strict';
// Reset a user's MFA and lockout so they re-enrol at next sign-in:  npm run mfa-reset -- admin
const db = require('../lib/db');

const username = process.argv[2] || 'admin';
const r = db.get().prepare(`UPDATE users SET mfa_enabled = 0, mfa_secret = NULL, mfa_pending_secret = NULL, mfa_last_step = 0,
  failed_attempts = 0, locked_until = NULL WHERE username = ?`).run(username);
if (!r.changes) { console.error(`No user "${username}".`); process.exit(1); }
db.audit('cli', 'users.mfa_reset', `${username} MFA reset from the command line`);
console.log(`${username}: MFA cleared and account unlocked. A new QR code will be shown at next sign-in.`);
db.close();
