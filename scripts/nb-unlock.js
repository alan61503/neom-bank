'use strict';
// Clear a net banking lockout (what a branch officer does after verifying the customer).
//   node scripts/nb-unlock.js 51204471
const db = require('../lib/db');

const id = process.argv[2];
if (!/^\d{8,10}$/.test(String(id || ''))) {
  console.error('Usage: node scripts/nb-unlock.js <Customer ID>');
  process.exit(1);
}
const info = db.get().prepare('UPDATE nb_customers SET failed_attempts = 0, lock_level = 0, locked_until = NULL WHERE id = ?').run(id);
db.get().prepare('DELETE FROM nb_login_guard WHERE login_key = ?').run(id);
if (info.changes) {
  db.audit('branch-officer', 'nb.login.unlocked', `cust:${id} lockout cleared from the command line`);
  console.log(`Net banking access for ${id} unlocked.`);
} else console.log(`No customer ${id}.`);
db.close();
