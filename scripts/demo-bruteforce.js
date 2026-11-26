'use strict';
/*
 * demo-bruteforce.js — RED vs BLUE: login brute-force → real account lockout.
 *
 * Run from a SECOND terminal while `npm start` runs in the first:
 *     npm run demo:bruteforce
 *
 * It sends REAL HTTPS POSTs to the app's own /login on 127.0.0.1 with wrong
 * passwords for the seeded `analyst` staff account, then the correct one. This drives the
 * app's genuine rate-limit + per-account lockout path: `locked_until` actually
 * changes in the database, and the correct password is refused while locked.
 * Watch terminal 1 (server stdout) and the browser Live activity page.
 */
const db = require('../lib/db');
const sec = require('../lib/security');
const { Client, c, hr, sleep, BASE } = require('./demo-client');

const USER = process.env.KAVERI_DEMO_USER || 'analyst';
const GOOD = process.env.KAVERI_DEMO_PASS || 'ChangeMe!Analyst1';
const WRONG = 'hunter2-wrong';
const ATTEMPTS = sec.LOCKOUT.maxFailures; // 5 by default

function lockState() {
  const r = db.get().prepare('SELECT failed_attempts, locked_until FROM users WHERE username = ?').get(USER);
  return r || { failed_attempts: '-', locked_until: null };
}

async function main() {
  console.log(c.bold('\nNeom Bank staff portal — brute force vs account lockout') + c.dim(`  (${BASE})`));
  console.log(c.dim('Real HTTP to this server only · all traffic stays on 127.0.0.1.'));

  const target = db.get().prepare('SELECT username FROM users WHERE username = ?').get(USER);
  if (!target) { console.error(c.red(`\nNo "${USER}" account. Run: npm run seed`)); process.exit(1); }

  // Arrange: clear any previous lockout so the demo is repeatable.
  try { db.get().exec('PRAGMA busy_timeout = 4000;'); } catch { /* ignore */ }
  db.get().prepare('UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE username = ?').run(USER);
  console.log(c.dim(`\n[setup] cleared previous lockout for "${USER}". Policy: lock after ${ATTEMPTS} failures for ${sec.LOCKOUT.lockMinutes} min.`));

  const client = new Client();
  await client.get('/staff/login'); // obtain a session cookie + CSRF token

  hr(`RED TEAM — guessing ${USER}'s password`);
  for (let i = 1; i <= ATTEMPTS; i++) {
    const r = await client.post('/staff/login', { username: USER, password: `${WRONG}-${i}` });
    const st = lockState();
    const tag = r.status === 423 ? c.red('LOCKED 423') : r.status === 429 ? c.yellow('RATE-LIMITED 429') : c.yellow(`${r.status} rejected`);
    console.log(`  attempt ${i}/${ATTEMPTS}  POST /staff/login  → ${tag}   ${c.dim(`db: failed_attempts=${st.failed_attempts}${st.locked_until ? ' locked_until=' + st.locked_until : ''}`)}`);
    await sleep(250);
  }

  const locked = lockState();
  hr('BLUE TEAM — the control that fired');
  if (locked.locked_until) {
    console.log(c.green(`  ✔ Account "${USER}" is now LOCKED in the database until ${locked.locked_until}.`));
  } else {
    console.log(c.yellow('  (No lock recorded — was the account already locked? Re-run after a reseed.)'));
  }

  hr('RED TEAM — trying the CORRECT password while locked');
  const good = await client.post('/staff/login', { username: USER, password: GOOD });
  if (good.status === 423) {
    console.log(c.green(`  ✔ Correct password REFUSED with HTTP 423 (locked) — lockout beats a known-good credential.`));
  } else if (good.status === 429) {
    console.log(c.yellow('  Rate-limited (429) before reaching the password check — also a valid defence.'));
  } else if (good.location === '/staff') {
    console.log(c.red('  ⚠ Correct password accepted — the account was not locked (unexpected).'));
  } else {
    console.log(c.yellow(`  HTTP ${good.status} (location ${good.location || '-'}).`));
  }

  const after = lockState();
  hr('DB state after the run');
  console.log(`  users row for ${USER}: ${c.cyan(`failed_attempts=${after.failed_attempts}`)}  ${c.cyan(`locked_until=${after.locked_until || 'null'}`)}`);
  console.log(c.dim(`\n  Terminal 1 (npm start) shows the matching [activity] lines: the POST /staff/login 423 and the`));
  console.log(c.dim(`  "DB UPDATE users set failed_attempts, locked_until" write. An admin can unlock from /staff/security,`));
  console.log(c.dim(`  or run: npm run seed  (to reset everything).\n`));
  db.close();
}

main().catch((e) => { console.error(c.red('\nRun failed: ' + e.message)); console.error(c.dim('Is the server running?  npm start   (HTTPS on 127.0.0.1:9445)')); process.exit(1); });
