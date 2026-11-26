'use strict';
// Print a net banking customer's current authenticator code (for presenting without a phone).
//   npm run nb:otp -- 51204471
// Works during first-time linking too (uses the pending key shown as a QR code).
// Local machine only: reads the database file and decrypts the stored key.
// Add --code to print just the 6 digits.
const db = require('../lib/db');
const totp = require('../lib/totp');
const u = require('../lib/bank/util');

const args = process.argv.slice(2);
const id = args.find((a) => /^\d{8,10}$/.test(a));
const bare = args.includes('--code');
if (!id) {
  console.error('Usage: npm run nb:otp -- <Customer ID>   e.g. npm run nb:otp -- 51204471');
  process.exit(1);
}
const c = db.get().prepare('SELECT id, name, totp_enabled, totp_secret_enc, totp_pending_enc FROM nb_customers WHERE id = ?').get(id);
if (!c) {
  console.error(`No customer with Customer ID ${id}. Run npm run seed first.`);
  db.close();
  process.exit(1);
}
const secret = u.open(c.totp_enabled ? c.totp_secret_enc : c.totp_pending_enc);
if (!secret) {
  console.log(`${c.name} (${id}) has not started linking an authenticator yet. Log in with the password first; the QR page creates the key.`);
  db.close();
  process.exit(0);
}
const code = totp.codeAt(secret, totp.currentStep());
const left = totp.STEP_SECONDS - (Math.floor(Date.now() / 1000) % totp.STEP_SECONDS);
if (bare) console.log(code);
else console.log(`${c.totp_enabled ? 'Current' : 'Linking'} code for ${c.name} (${id}): ${code}   valid ~${left}s; each code works once`);
db.close();
