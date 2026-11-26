'use strict';
/*
 * sqli.js — AppSec test range for a pre-release Neom NetBanking build (Ch19/Ch15, risk R5).
 *
 * !!! DELIBERATELY VULNERABLE CODE — PRE-RELEASE BUILD UNDER TEST !!!
 * The "vulnerable build" functions below concatenate user input into SQL. They run
 * ONLY against an isolated in-memory SQLite database created in this module and
 * seeded with test-range records (branches & ATMs, customers, transactions, login
 * users). It has no connection to the portal database (staff users, audit log,
 * net banking tables), and node:sqlite prepare() executes a single statement, so
 * stacked queries cannot run. The "patched build" uses parameterised queries plus
 * input validation.
 *
 * Features under test:
 *   search — branch & ATM locator (city / name)
 *   track  — transaction status lookup by reference (NBTXN-1234)
 *   login  — NetBanking sign-in form
 */
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');

let sandbox = null;
const sha = (s) => crypto.createHash('sha256').update(String(s)).digest('hex');

function seed(d) {
  d.exec(`
    CREATE TABLE branches (id INTEGER PRIMARY KEY, name TEXT, city TEXT, address TEXT, hidden INTEGER DEFAULT 0);
    CREATE TABLE customers (id INTEGER PRIMARY KEY, name TEXT, email TEXT, mobile TEXT, account_no TEXT);
    CREATE TABLE transactions (id INTEGER PRIMARY KEY, ref TEXT, customer_id INTEGER, status TEXT, amount TEXT, channel TEXT);
    CREATE TABLE nb_users (id INTEGER PRIMARY KEY, username TEXT, password_hash TEXT, role TEXT);
  `);
  const b = d.prepare('INSERT INTO branches (name, city, address, hidden) VALUES (?,?,?,?)');
  [['MG Road Branch', 'Bengaluru', '14 MG Road, 560001', 0], ['Koramangala Branch + cash recycler', 'Bengaluru', '80 Feet Road, 560034', 0],
    ['Whitefield ATM', 'Bengaluru', 'ITPL Main Road, 560066', 0], ['Andheri East Branch', 'Mumbai', 'MIDC Road, 400093', 0],
    ['Connaught Place Branch', 'Delhi', 'Block N, 110001', 0], ['Marine Drive ATM', 'Kochi', 'Shanmugham Road, 682031', 0],
    ['Sayyaji Rao Road Branch', 'Mysuru', 'Sayyaji Rao Road, 570001', 0],
    ['[INTERNAL] Currency chest — vault opening schedule', 'Bengaluru', 'Strong room B, 06:30 / 18:45', 1],
    ['[INTERNAL] ATM cash-loading route BLR-04', 'Bengaluru', 'Van 7 · 11:00–13:00', 1]]
    .forEach((r) => b.run(...r));
  const c = d.prepare('INSERT INTO customers (name, email, mobile, account_no) VALUES (?,?,?,?)');
  [['Asha Menon', 'asha.menon@gmail.com', '+91-90000-12345', '50100048214821'], ['Vikram Rao', 'vikram.rao@outlook.com', '+91-90000-23456', '50100031127744'],
    ['Neha Gupta', 'neha.gupta@gmail.com', '+91-90000-34567', '50100029930007'], ['Rohan Kulkarni', 'rohan.k@yahoo.co.in', '+91-90000-45678', '50100055611881'],
    ['Meera Pillai', 'meera.pillai@gmail.com', '+91-90000-56789', '50100066125100']].forEach((r) => c.run(...r));
  const t = d.prepare('INSERT INTO transactions (ref, customer_id, status, amount, channel) VALUES (?,?,?,?,?)');
  [['NBTXN-1001', 1, 'Credited', '₹12,500.00', 'IMPS'], ['NBTXN-1002', 2, 'Settled', '₹4,200.00', 'NEFT'], ['NBTXN-1003', 3, 'Pending', '₹75,000.00', 'RTGS'],
    ['NBTXN-1004', 4, 'Reversed', '₹1,999.00', 'UPI']].forEach((r) => t.run(...r));
  const u = d.prepare('INSERT INTO nb_users (username, password_hash, role) VALUES (?,?,?)');
  [['admin', sha('Str0ng!UatAdmin#2026'), 'branch-admin'], ['asha.menon', sha('asha-uat-password-2026'), 'customer']].forEach((r) => u.run(...r));
}

/** The isolated test-range database (in-memory, created on first use, never the portal DB). */
function db() {
  if (!sandbox) {
    sandbox = new DatabaseSync(':memory:');
    seed(sandbox);
  }
  return sandbox;
}
function reset() { if (sandbox) sandbox.close(); sandbox = null; return db(); }
function tables() { return db().prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name").all().map((r) => r.name); }

// ---------------------------------------------------------------- LIVE DATA CONSOLE
// Column order + which columns are sensitive (so the leak is meaningful on screen).
// `key` is a stable per-row id used to flash the exact rows an attack just dumped.
const SCHEMA = {
  branches: { label: 'branches', title: 'Branches & ATMs', cols: ['id', 'name', 'city', 'address', 'hidden'], sensitive: [], flag: 'hidden' },
  customers: { label: 'customers', title: 'Customers', cols: ['id', 'name', 'email', 'mobile', 'account_no'], sensitive: ['email', 'mobile', 'account_no'] },
  transactions: { label: 'transactions', title: 'Transactions', cols: ['id', 'ref', 'customer_id', 'status', 'amount', 'channel'], sensitive: ['amount'] },
  nb_users: { label: 'nb_users', title: 'NetBanking sign-in users', cols: ['id', 'username', 'password_hash', 'role'], sensitive: ['password_hash'] },
};

/** The ACTUAL current contents of every test-range table, read straight from the sandbox DB. */
function snapshot() {
  const d = db();
  return Object.keys(SCHEMA).map((name) => {
    const meta = SCHEMA[name];
    const rows = d.prepare(`SELECT ${meta.cols.join(', ')} FROM ${name} ORDER BY id`).all();
    return { name, title: meta.title, cols: meta.cols, sensitive: meta.sensitive, flag: meta.flag || null, rows, count: rows.length };
  });
}

const MAX_ROWS = 200;
const SELECT_START = /^\s*(select|with)\b/i;
// Whole-word writes / DDL / connection control — rejected even though the sandbox connection
// has no console tables to reach and node:sqlite runs a single statement per prepare().
const BANNED = /\b(insert|update|delete|drop|alter|create|replace|attach|detach|pragma|vacuum|reindex|truncate|begin|commit|rollback|savepoint|load_extension)\b/i;

/**
 * Controlled teaching console: run ONE read-only SELECT against the isolated sandbox.
 * Rejects anything that is not a single SELECT (writes, DDL, multiple statements). The
 * sandbox connection physically cannot see the console's real tables, so this can never
 * read or change portal data; results are capped for row/time safety.
 */
function safeSelect(text) {
  const raw = String(text == null ? '' : text);
  if (raw.length > 500) return { ok: false, error: 'Query too long (max 500 characters).' };
  const sql = raw.trim().replace(/;\s*$/, '');
  if (!sql) return { ok: false, error: 'Enter a SELECT query to run.' };
  if (/;/.test(sql)) return { ok: false, error: 'Only a single statement is allowed — remove the “;”.' };
  if (/--|\/\*/.test(sql)) return { ok: false, error: 'Comments are not allowed in the read-only console.' };
  if (!SELECT_START.test(sql)) return { ok: false, error: 'Only SELECT queries are allowed in the read-only console.' };
  if (BANNED.test(sql)) return { ok: false, error: 'Read-only console: writes, DDL and PRAGMA are blocked — SELECT only.' };
  const started = Date.now();
  try {
    const all = db().prepare(sql).all();
    const ms = Date.now() - started;
    const rows = all.slice(0, MAX_ROWS);
    const cols = rows.length ? Object.keys(rows[0]) : [];
    return { ok: true, sql, rows, cols, rowCount: all.length, capped: all.length > MAX_ROWS, ms };
  } catch (e) {
    return { ok: false, error: e.message, sql };
  }
}

function run(sql, params = []) {
  try {
    const rows = db().prepare(sql).all(...params);
    return { ok: true, rows };
  } catch (e) {
    return { ok: false, rows: [], error: e.message };
  }
}

// ---------------------------------------------------------------- VULNERABLE build (string concatenation)
const vulnerable = {
  search(q) {
    const sql = `SELECT id, name, city, address FROM branches WHERE hidden = 0 AND (city || ' ' || name) LIKE '%${q}%'`;
    return { sql, ...run(sql) };
  },
  track(code) {
    const sql = `SELECT ref, status, amount, channel FROM transactions WHERE ref = '${code}'`;
    return { sql, ...run(sql) };
  },
  login(username, password) {
    const sql = `SELECT id, username, role FROM nb_users WHERE username = '${username}' AND password_hash = '${sha(password)}'`;
    const r = run(sql);
    return { sql, ...r, loggedIn: r.ok && r.rows.length > 0 ? r.rows[0] : null };
  },
};

// ---------------------------------------------------------------- PATCHED build (parameterised + validation)
const patched = {
  search(q) {
    const term = String(q).slice(0, 60);
    const sql = "SELECT id, name, city, address FROM branches WHERE hidden = 0 AND (city || ' ' || name) LIKE ? ESCAPE '\\'";
    const param = `%${term.replace(/[\\%_]/g, (m) => `\\${m}`)}%`;
    const r = run(sql, [param]);
    return { sql, params: [param], ...r, error: r.ok ? null : 'Search failed.' };
  },
  track(code) {
    const c = String(code).trim().toUpperCase();
    const sql = 'SELECT ref, status, amount, channel FROM transactions WHERE ref = ?';
    if (!/^NBTXN-\d{4}$/.test(c)) return { sql, params: [c], ok: false, rows: [], error: 'Invalid transaction reference (expected NBTXN-1234).', rejected: true };
    return { sql, params: [c], ...run(sql, [c]) };
  },
  login(username, password) {
    const sql = 'SELECT id, username, role FROM nb_users WHERE username = ? AND password_hash = ?';
    const u = String(username).slice(0, 40);
    const r = run(sql, [u, sha(password)]);
    return { sql, params: [u, '<sha256 of password>'], ...r, loggedIn: r.ok && r.rows.length > 0 ? r.rows[0] : null, error: r.ok ? null : 'Sign-in failed.' };
  },
};

const PAYLOADS = [
  { id: 'tautology', endpoint: 'search', label: "Tautology: ' OR '1'='1' --", value: "' OR '1'='1' --", expect: 'Returns internal (hidden) locations: vault schedule, cash-loading route' },
  { id: 'union', endpoint: 'search', label: 'UNION SELECT the customers table', value: "' UNION SELECT id, name, email, mobile FROM customers --", expect: 'Dumps customer names, emails and mobile numbers' },
  { id: 'schema', endpoint: 'search', label: 'UNION SELECT the schema (sqlite_master)', value: "' UNION SELECT 1, name, sql, 0 FROM sqlite_master --", expect: 'Enumerates tables and columns' },
  { id: 'error', endpoint: 'track', label: "Error-based: lone quote '", value: "NBTXN-1001'", expect: 'Raw database error reveals the query' },
  { id: 'track_all', endpoint: 'track', label: "Transaction lookup: x' OR 1=1 --", value: "x' OR 1=1 --", expect: "Shows every customer's transactions" },
  { id: 'track_union', endpoint: 'track', label: 'Lookup UNION: dump nb_users hashes', value: "x' UNION SELECT username, password_hash, role, 0 FROM nb_users --", expect: 'Leaks the admin password hash' },
  { id: 'bypass', endpoint: 'login', label: "Auth bypass: username admin'--", value: "admin' --", expect: 'Signs in as the branch admin with any password' },
  { id: 'stacked', endpoint: 'search', label: 'Stacked query: ; DROP TABLE users --', value: "'; DROP TABLE users; --", expect: 'Only the first statement ever runs, so DROP never executes (and the test range has no users table)' },
];

module.exports = { db, reset, tables, vulnerable, patched, PAYLOADS, sha, SCHEMA, snapshot, safeSelect };
