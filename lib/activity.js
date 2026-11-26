'use strict';
/*
 * activity.js — a small in-process "live activity" bus for making the backend
 * visible during a demo. Two feeds are recorded:
 *
 *   • http  — one line per handled HTTP request (method, path, status, the
 *             effective source IP and the WAF/IDS verdict the request earned).
 *   • db    — one line per database WRITE (INSERT / UPDATE / DELETE), produced by
 *             instrumenting the db wrapper (lib/db.js). Only the table, the
 *             operation, the affected row id and the *column names* that changed
 *             are recorded — never the values, so nothing sensitive is streamed.
 *
 * Entries go onto an EventEmitter (the SSE endpoint subscribes) and into a small
 * ring buffer (so a freshly-opened page shows recent history). When stdout
 * printing is enabled the same entry is also written as a compact structured
 * line, so a second terminal running `npm start` shows the activity too.
 *
 * Everything is in-process: no traffic leaves 127.0.0.1.
 */
const { EventEmitter } = require('node:events');

const bus = new EventEmitter();
bus.setMaxListeners(200);

const MAX = 250;
const ring = [];
let seq = 0;
let stdoutOn = false;

/** Turn the compact stdout line on/off (server start enables it; tests leave it off). */
function setStdout(on) { stdoutOn = !!on; }

function push(entry) {
  seq += 1;
  entry.seq = seq;
  entry.at = new Date().toISOString();
  ring.push(entry);
  if (ring.length > MAX) ring.shift();
  bus.emit('activity', entry);
  if (stdoutOn) process.stdout.write(`${line(entry)}\n`);
  return entry;
}

function line(e) {
  const t = e.at.slice(11, 19);
  if (e.type === 'http') {
    return `[activity ${t}] HTTP ${String(e.method).padEnd(4)} ${String(e.status)} ${e.path}  src=${e.ip || '-'}  verdict=${e.verdict || 'pass'}`;
  }
  return `[activity ${t}] DB   ${String(e.op).padEnd(6)} ${e.table}${e.rowid != null ? `#${e.rowid}` : ''}  rows=${e.changes != null ? e.changes : '-'}  (${e.change || ''})`;
}

/** Record a handled HTTP request. */
function http({ method, path, status, ip, verdict }) {
  return push({ type: 'http', method, path, status, ip: ip || null, verdict: verdict || null });
}

// Columns we never name in the feed even as a label (defence in depth; we never
// log values anyway). Password/secret column *names* are harmless, but we keep
// the feed focused on what a demo wants to see.
function describeChange(op, table, sql, info) {
  if (op === 'INSERT') return `new row in ${table}`;
  if (op === 'DELETE') return `${info && info.changes != null ? info.changes : '?'} row(s) removed`;
  // UPDATE: list the SET column names (not their values).
  const m = /set\s+(.+?)\s+where/is.exec(sql) || /set\s+(.+)$/is.exec(sql);
  if (!m) return 'updated';
  const cols = m[1].split(',')
    .map((c) => (c.split('=')[0] || '').trim().replace(/["`[\]]/g, ''))
    .filter(Boolean);
  return cols.length ? `set ${cols.join(', ')}` : 'updated';
}

/** Record a database write. Called by the db wrapper for INSERT/UPDATE/DELETE. */
function dbWrite({ op, table, sql, info }) {
  return push({
    type: 'db',
    op,
    table,
    rowid: op === 'INSERT' && info && info.lastInsertRowid != null ? Number(info.lastInsertRowid) : null,
    changes: info && info.changes != null ? Number(info.changes) : null,
    change: describeChange(op, table, sql, info),
  });
}

function recent(limit = 60) {
  return ring.slice(-limit);
}

module.exports = { bus, http, dbWrite, recent, setStdout };
