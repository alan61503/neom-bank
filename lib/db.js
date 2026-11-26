'use strict';
/*
 * db.js — node:sqlite (DatabaseSync) holding all dynamic state of the staff portal:
 * RBAC users (scrypt-hashed, TOTP MFA, lockout counters), a hash-chained audit
 * log, SOC alerts and dynamic firewall rules, branch & ATM devices, risks and the
 * phishing awareness exercise (campaigns + mailbox). Net banking tables are created
 * by lib/bank/schema.js. Every query is parameterised. Static framework data lives
 * in data.js/catalog.js.
 */
const path = require('node:path');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');
const activity = require('./activity');

const DB_PATH = process.env.KAVERI_DB || path.join(__dirname, '..', 'neom.db');
const GENESIS = '0'.repeat(64);

const INSERT_RE = /^\s*INSERT\s+(?:OR\s+\w+\s+)?INTO\s+["`]?([A-Za-z_][A-Za-z0-9_]*)/i;
const UPDATE_RE = /^\s*UPDATE\s+["`]?([A-Za-z_][A-Za-z0-9_]*)/i;
const DELETE_RE = /^\s*DELETE\s+FROM\s+["`]?([A-Za-z_][A-Za-z0-9_]*)/i;

/** Detect a write statement and its target table, or null for reads/DDL. */
function writeTarget(sql) {
  let m = INSERT_RE.exec(sql); if (m) return { op: 'INSERT', table: m[1] };
  m = UPDATE_RE.exec(sql); if (m) return { op: 'UPDATE', table: m[1] };
  m = DELETE_RE.exec(sql); if (m) return { op: 'DELETE', table: m[1] };
  return null;
}

/**
 * Wrap prepare() so every INSERT/UPDATE/DELETE that actually runs is reported to
 * the live activity feed (table, operation, row id, redacted column list). Reads
 * (.get/.all) are untouched. Instrumentation never changes the return value.
 */
function instrument(database) {
  const origPrepare = database.prepare.bind(database);
  database.prepare = (sql) => {
    const stmt = origPrepare(sql);
    const w = writeTarget(sql);
    if (w) {
      const { op, table } = w;
      const origRun = stmt.run.bind(stmt);
      stmt.run = (...args) => {
        const info = origRun(...args);
        try { activity.dbWrite({ op, table, sql, info }); } catch { /* feed must never break a write */ }
        return info;
      };
    }
    return stmt;
  };
  return database;
}

let db;
function get() {
  if (!db) {
    db = instrument(new DatabaseSync(DB_PATH));
    db.exec('PRAGMA journal_mode = WAL;');
    init();
    // lazily seed the operational data (never users) on first use
    const row = db.prepare('SELECT COUNT(*) AS c FROM risks').get();
    if (!row.c) require('./demo-seed').seedDemo(module.exports);
  }
  return db;
}

function close() { if (db) { db.close(); db = null; } }

function init() {
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE NOT NULL,
      display_name TEXT NOT NULL,
      role TEXT NOT NULL,            -- security_admin | privacy_officer | read_only
      password_hash TEXT NOT NULL,
      mfa_enabled INTEGER NOT NULL DEFAULT 0,
      mfa_secret TEXT,
      mfa_pending_secret TEXT,
      mfa_last_step INTEGER NOT NULL DEFAULT 0,
      failed_attempts INTEGER NOT NULL DEFAULT 0,
      locked_until TEXT,
      last_login TEXT
    );
    CREATE TABLE IF NOT EXISTS audit (
      id INTEGER PRIMARY KEY,
      at TEXT NOT NULL,
      actor TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT '',
      action TEXT NOT NULL,
      detail TEXT,
      prev_hash TEXT NOT NULL,
      hash TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);

    CREATE TABLE IF NOT EXISTS risks (
      id TEXT PRIMARY KEY, scenario TEXT NOT NULL, vuln TEXT NOT NULL, assets TEXT NOT NULL,
      l INTEGER NOT NULL, i INTEGER NOT NULL, controls TEXT NOT NULL, rl INTEGER NOT NULL, ri INTEGER NOT NULL,
      owner TEXT NOT NULL DEFAULT 'CISO', status TEXT NOT NULL DEFAULT 'Treating', updated_at TEXT);

    CREATE TABLE IF NOT EXISTS soc_runs (
      id INTEGER PRIMARY KEY AUTOINCREMENT, scenario TEXT NOT NULL, actor TEXT NOT NULL, started_at TEXT NOT NULL,
      finished_at TEXT, events INTEGER NOT NULL DEFAULT 0, dropped INTEGER NOT NULL DEFAULT 0, alerts INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS alerts (
      id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, run_id INTEGER, scenario TEXT, sid INTEGER NOT NULL,
      rule TEXT NOT NULL, type TEXT NOT NULL, severity TEXT NOT NULL, mitre_id TEXT, mitre_name TEXT, tactic TEXT,
      src_ip TEXT, dst_ip TEXT, target TEXT, detail TEXT, response TEXT, block_ip TEXT, device_id TEXT,
      status TEXT NOT NULL DEFAULT 'open', acted_by TEXT, acted_at TEXT, action_taken TEXT);
    CREATE TABLE IF NOT EXISTS fw_dynamic (
      id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, ip TEXT NOT NULL, reason TEXT,
      alert_id INTEGER, created_by TEXT NOT NULL, created_at TEXT NOT NULL);

    CREATE TABLE IF NOT EXISTS iot_devices (
      id TEXT PRIMARY KEY, name TEXT NOT NULL, type TEXT NOT NULL, vlan INTEGER NOT NULL, home_vlan INTEGER NOT NULL,
      ip TEXT NOT NULL, mac TEXT NOT NULL, model TEXT NOT NULL, location TEXT NOT NULL,
      firmware TEXT NOT NULL, latest_firmware TEXT NOT NULL, default_creds INTEGER NOT NULL, telnet INTEGER NOT NULL,
      cred_ref TEXT, cred_hash TEXT, cert_cn TEXT, cert_serial TEXT, cert_fingerprint TEXT, cert_expires TEXT, cert_sig TEXT, cert_claim TEXT,
      last_seen TEXT, status TEXT NOT NULL DEFAULT 'online');
    CREATE TABLE IF NOT EXISTS iot_events (
      id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, device_id TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, detail TEXT);

    CREATE TABLE IF NOT EXISTS employees (id TEXT PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL, department TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS phish_campaigns (
      id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, template TEXT NOT NULL, domain_key TEXT NOT NULL,
      from_name TEXT NOT NULL, from_addr TEXT NOT NULL, subject TEXT NOT NULL, body TEXT NOT NULL, raw TEXT NOT NULL,
      controls_on INTEGER NOT NULL, score INTEGER NOT NULL, verdict TEXT NOT NULL, spf TEXT, dkim TEXT, dmarc TEXT,
      decision TEXT NOT NULL, reasons TEXT, banners TEXT, indicators TEXT, created_by TEXT NOT NULL, created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS phish_messages (
      id INTEGER PRIMARY KEY AUTOINCREMENT, campaign_id INTEGER, employee_id TEXT NOT NULL, token TEXT UNIQUE NOT NULL,
      folder TEXT NOT NULL, from_name TEXT NOT NULL, from_addr TEXT NOT NULL, subject TEXT NOT NULL, body TEXT NOT NULL,
      link_text TEXT, delivered_at TEXT NOT NULL, opened_at TEXT, clicked_at TEXT, submitted_at TEXT, reported_at TEXT);
  `);
  require('./bank/schema').init(db); // net banking tables (customers, accounts, ledger, ...)
}

function now() { return new Date().toISOString(); }

// --- settings ----------------------------------------------------------------
function setting(key, fallback = null) {
  const r = get().prepare('SELECT value FROM settings WHERE key = ?').get(key);
  return r ? r.value : fallback;
}
function setSetting(key, value) {
  get().prepare('INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').run(key, String(value));
}

// --- users -------------------------------------------------------------------
function getUser(username) {
  return get().prepare('SELECT * FROM users WHERE username = ?').get(username);
}
function getUserById(id) {
  return get().prepare('SELECT * FROM users WHERE id = ?').get(id);
}
function allUsers() {
  return get().prepare(`SELECT id, username, display_name, role, mfa_enabled, failed_attempts, locked_until, last_login
    FROM users ORDER BY id`).all();
}

// --- tamper-evident audit log (SHA-256 hash chain) -----------------------------
function computeHash(e, prevHash) {
  const payload = [e.id, e.at, e.actor, e.role, e.action, e.detail == null ? '' : e.detail, prevHash].join('|');
  return crypto.createHash('sha256').update(payload).digest('hex');
}

function audit(actor, action, detail, role = '') {
  const d = get();
  const last = d.prepare('SELECT id, hash FROM audit ORDER BY id DESC LIMIT 1').get();
  const prev = last ? last.hash : GENESIS;
  const e = { id: last ? last.id + 1 : 1, at: now(), actor: actor || 'system', role: role || '', action,
    detail: detail == null ? '' : String(detail) };
  const hash = computeHash(e, prev);
  d.prepare('INSERT INTO audit (id, at, actor, role, action, detail, prev_hash, hash) VALUES (?,?,?,?,?,?,?,?)')
    .run(e.id, e.at, e.actor, e.role, e.action, e.detail, prev, hash);
  return { ...e, prev_hash: prev, hash };
}
function recentAudit(limit = 20) {
  return get().prepare('SELECT * FROM audit ORDER BY id DESC LIMIT ?').all(limit);
}
function verifyAudit() {
  const rows = get().prepare('SELECT * FROM audit ORDER BY id ASC').all();
  let prev = GENESIS;
  for (const r of rows) {
    if (r.prev_hash !== prev) {
      return { ok: false, count: rows.length, brokenAt: r.id,
        reason: `Entry #${r.id}: prev_hash does not match entry #${r.id - 1}'s hash — the chain link is broken (a row was deleted or re-ordered).` };
    }
    if (computeHash(r, prev) !== r.hash) {
      return { ok: false, count: rows.length, brokenAt: r.id,
        reason: `Entry #${r.id}: contents were altered after writing — recomputed SHA-256 differs from the stored hash.` };
    }
    prev = r.hash;
  }
  return { ok: true, count: rows.length, brokenAt: null, reason: `All ${rows.length} entries verified: hash chain intact.` };
}
/** Tamper test: silently edit one entry WITHOUT fixing its hash, as an attacker with DB access would. */
function tamperAudit(id) {
  const d = get();
  const t = id ? d.prepare('SELECT * FROM audit WHERE id = ?').get(id)
    : d.prepare("SELECT * FROM audit WHERE action LIKE 'auth.login%' OR action LIKE 'soc.%' ORDER BY id DESC LIMIT 1").get()
      || d.prepare('SELECT * FROM audit ORDER BY id DESC LIMIT 1 OFFSET 1').get();
  if (!t || String(t.detail).endsWith(' [SILENTLY ALTERED]')) return t ? t.id : null;
  d.prepare('UPDATE audit SET detail = ? WHERE id = ?').run(`${t.detail} [SILENTLY ALTERED]`, t.id);
  return t.id;
}
/** Tamper test: undo the edit above (restores the original text, so the hash matches again). */
function untamperAudit() {
  const rows = get().prepare("SELECT id, detail FROM audit WHERE detail LIKE '% [SILENTLY ALTERED]'").all();
  for (const r of rows) get().prepare('UPDATE audit SET detail = ? WHERE id = ?').run(r.detail.replace(/ \[SILENTLY ALTERED\]$/, ''), r.id);
  return rows.length;
}

// --- operational data reset -------------------------------------------------------
const DEMO_TABLES = ['risks', 'soc_runs', 'alerts', 'fw_dynamic', 'iot_devices', 'iot_events', 'employees', 'phish_campaigns', 'phish_messages'];

function resetDemo(actor) {
  const d = get();
  for (const t of DEMO_TABLES) d.exec(`DELETE FROM ${t}`); // fixed whitelist of table names, no user input
  d.prepare("DELETE FROM settings WHERE key LIKE 'sqli.%' OR key LIKE 'phish.%'").run();
  require('./sqli').reset();
  require('./demo-seed').seedDemo(module.exports);
  audit(actor || 'system', 'demo.reset', 'Operational tables re-seeded (users and audit chain kept)');
}

module.exports = {
  get, close, DB_PATH, now, GENESIS,
  setting, setSetting,
  getUser, getUserById, allUsers,
  audit, recentAudit, verifyAudit, tamperAudit, untamperAudit, computeHash,
  resetDemo, DEMO_TABLES,
};
