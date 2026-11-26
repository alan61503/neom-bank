'use strict';
/*
 * demo-sqli.js — RED vs BLUE: SQL injection on the pre-release NetBanking build, over real HTTP.
 *
 * Run from a SECOND terminal while `npm start` runs in the first:
 *     npm run demo:sqli
 *
 * It signs in as admin (TOTP handled via the local secret, like `npm run totp`)
 * and sends REAL HTTPS requests to POST /staff/store/live, which passes through the
 * app's genuine firewall-deny / IDS / WAF middleware against the ISOLATED
 * in-memory test-range DB (never the portal's real tables). It then exercises the
 * blue-team responses for real:
 *   • "Block IP"      → a deny rule is installed; the attacker's next request 403s.
 *   • "Patched build" → the live route switches to parameterised queries; the same
 *                        payload stops leaking.
 * Every request and result is printed; watch the browser Live activity / SOC view.
 */
const db = require('../lib/db');
const sqli = require('../lib/sqli');
const { Client, loginAdmin, c, hr, sleep, BASE } = require('./demo-client');

const ATTACKER = '192.0.2.45';
const UNION = "' UNION SELECT id, name, email, mobile FROM customers --";

function alertsCount() { return db.get().prepare("SELECT COUNT(*) n FROM alerts WHERE scenario = 'sqli-lab'").get().n; }
function blockCount() { return db.get().prepare('SELECT COUNT(*) n FROM fw_dynamic WHERE ip = ?').get(ATTACKER).n; }
function consoleUsers() { return db.get().prepare('SELECT COUNT(*) n FROM users').get().n; }

async function attack(client, label, input, extra = {}) {
  const r = await client.json('/staff/store/live', { endpoint: extra.endpoint || 'search', input, as: 'attacker', password: extra.password });
  const b = r.body || {};
  let verdict;
  if (r.status === 403 && b.blockedBy === 'firewall') verdict = c.green('403 Forbidden — dropped at the firewall (deny rule)');
  else if (r.status === 403 && b.blockedBy === 'waf') verdict = c.green('403 Forbidden — blocked by the WAF');
  else if (b.loggedIn) verdict = (b.bypass ? c.red('AUTH BYPASS') : 'logged in') + ` as ${b.loggedIn.username}`;
  else if (b.leaked) verdict = c.red(`DATA LEAKED — ${b.rows.length} row(s)`);
  else verdict = c.green('no leak') + (b.rows ? ` (${b.rows.length} row(s))` : '');
  console.log(`  ${c.bold(label)}`);
  console.log(`    ${c.dim('POST /staff/store/live')}  input=${c.cyan(JSON.stringify(input))}`);
  console.log(`    → HTTP ${r.status}  ${verdict}`);
  if (b.sql) console.log(`    ${c.dim('SQL:')} ${b.sql}`);
  if (b.params) console.log(`    ${c.dim('params:')} ${JSON.stringify(b.params)}`);
  if (b.leaked && b.rows && b.rows.length) console.log(`    ${c.dim('leaked:')} ${JSON.stringify(b.rows.slice(0, 2))}${b.rows.length > 2 ? ' …' : ''}`);
  await sleep(300);
  return b;
}

async function main() {
  console.log(c.bold('\nNeom Bank staff portal — SQL injection, red team vs blue team') + c.dim(`  (${BASE})`));
  console.log(c.dim('Real HTTP to this server only · the pre-release build runs on the isolated AppSec test range.'));

  const client = new Client();
  await loginAdmin(client);
  console.log(c.green('\n[auth] signed in as admin (password + TOTP) over HTTPS.'));

  const usersBefore = consoleUsers();
  await client.post('/staff/lab/sqli/defence', { action: 'reset' });
  console.log(c.dim('[setup] test range reset: pre-release build, WAF off, no IP block, data re-seeded.'));
  const alertsBefore = alertsCount();

  hr('RED TEAM — attack the vulnerable build');
  await attack(client, 'UNION dump of the customers table (branch locator)', UNION);
  await attack(client, 'Auth bypass on the NetBanking login form', "admin' --", { endpoint: 'login', password: 'not-the-password' });
  console.log(c.dim(`  IDS: ${alertsCount() - alertsBefore} new SQL-injection alert(s) streamed to the SOC (src ${ATTACKER}).`));

  hr('BLUE TEAM — block the attacker IP');
  await client.post('/staff/lab/sqli/defence', { action: 'block' });
  console.log(c.green(`  ✔ deny rule installed for ${ATTACKER} (fw_dynamic rows: ${blockCount()}).`));
  await attack(client, 'Same UNION payload, now blocked', UNION);

  hr('BLUE TEAM — unblock, then deploy the patched build');
  await client.post('/staff/lab/sqli/defence', { action: 'unblock' });
  await client.post('/staff/lab/sqli/defence', { action: 'patched' });
  console.log(c.green('  ✔ live route switched to parameterised queries (patched build).'));
  await attack(client, 'Same UNION payload against the patched build', UNION);
  const bypass = await attack(client, 'Auth bypass against the patched build', "admin' --", { endpoint: 'login', password: 'not-the-password' });

  hr('PROOF — server & DB state');
  console.log(`  IDS alerts (test range):     ${c.cyan(alertsCount())}`);
  console.log(`  deny rules for ${ATTACKER}:   ${c.cyan(blockCount())}  ${c.dim('(unblocked above)')}`);
  console.log(`  patched bypass succeeded:    ${bypass.loggedIn ? c.red('yes (unexpected)') : c.green('no')}`);
  console.log(`  staff users table rows:      ${c.cyan(consoleUsers())}  ${usersBefore === consoleUsers() ? c.green('(unchanged — test range is isolated)') : c.red('(CHANGED!)')}`);
  console.log(`  audit chain intact:          ${db.verifyAudit().ok ? c.green('yes') : c.red('NO')}`);
  console.log(`  test-range tables:           ${c.dim(sqli.tables().join(', '))}`);

  await client.post('/staff/lab/sqli/defence', { action: 'reset' });
  console.log(c.dim('\n[cleanup] test range reset to the pre-release build. Full reset: npm run seed.\n'));
  db.close();
}

main().catch((e) => { console.error(c.red('\nRun failed: ' + e.message)); console.error(c.dim('Is the server running and seeded?  npm start')); process.exit(1); });
