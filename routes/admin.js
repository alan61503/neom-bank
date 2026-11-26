'use strict';
/*
 * Portal security: tamper-evident audit log (verify / tamper test), users with
 * MFA and lockout state, the in-app DB inspector (admin only) and data reset.
 */
const crypto = require('node:crypto');

// whitelisted tables and how sensitive columns are presented
const TABLES = {
  users: { label: 'Users (scrypt + TOTP)', order: 'id', note: 'Passwords are scrypt hashes; no plaintext anywhere. TOTP secrets are shown truncated.' },
  audit: { label: 'Audit log (hash chain)', order: 'id DESC', note: 'Each row stores prev_hash and its own SHA-256 hash.' },
  alerts: { label: 'IDS alerts', order: 'id DESC', note: 'Written by the IDS engine, the SQLi test range and the phishing exercise.' },
  fw_dynamic: { label: 'Dynamic firewall rules', order: 'id', note: 'Rows inserted by SOC "block IP" and device quarantine.' },
  iot_devices: { label: 'Branch & ATM devices', order: 'id', note: 'Credentials are vault references + SHA-256 only; certificates are CA-signed claims.' },
  phish_messages: { label: 'Phishing mailbox', order: 'id DESC', note: 'The awareness exercise never stores a typed password: there is no such column.' },
  risks: { label: 'Risk register', order: 'id', note: '' },
};

function present(table, col, v) {
  if (v == null) return '';
  const s = String(v);
  if (table === 'users' && (col === 'mfa_secret' || col === 'mfa_pending_secret')) return `${s.slice(0, 4)}… (TOTP secret, truncated)`;
  return s;
}

module.exports = function adminRoutes(app, ctx) {
  const { db, sec } = ctx;
  const q = (sql) => db.get().prepare(sql);

  // ================================================================ audit log
  function renderAudit(req, res, verify) {
    const page = Math.max(0, Number(req.query.page) || 0);
    const rows = q('SELECT * FROM audit ORDER BY id DESC LIMIT 40 OFFSET ?').all(page * 40);
    const total = q('SELECT COUNT(*) c FROM audit').get().c;
    res.render('audit', { title: 'Audit log', rows, total, page, verify: verify || null, genesis: db.GENESIS });
  }
  app.get('/audit', ctx.requirePerm('audit.view'), (req, res) => renderAudit(req, res, null));
  app.post('/audit/verify', ctx.requirePerm('audit.view'), (req, res) => {
    const v = db.verifyAudit();
    ctx.audit(req, 'audit.verify', v.ok ? `chain intact (${v.count} entries)` : `chain BROKEN at #${v.brokenAt}`);
    if (sec.wantsJson(req)) return res.json(v);
    renderAudit(req, res, v);
  });
  app.post('/audit/tamper', ctx.requirePerm('audit.tamper'), (req, res) => {
    const id = db.tamperAudit();
    ctx.flash(req, 'err', `Entry #${id} was silently edited in the database (hash not updated). Now press Verify.`);
    res.redirect('/staff/audit');
  });
  app.post('/audit/untamper', ctx.requirePerm('audit.tamper'), (req, res) => {
    const n = db.untamperAudit();
    ctx.audit(req, 'audit.restore', `${n} tampered entr${n === 1 ? 'y' : 'ies'} restored from backup`);
    ctx.flash(req, 'ok', `${n} entr${n === 1 ? 'y' : 'ies'} restored from the write-once backup. Verify again.`);
    res.redirect('/staff/audit');
  });

  // ================================================================ users, MFA, lockouts, session
  app.get('/security', (req, res) => {
    const users = db.allUsers();
    res.render('security', { title: 'Users, MFA & sessions', users, mfaRoles: sec.MFA_ROLES, perms: sec.PERMS, lockout: sec.LOCKOUT,
      session: req.session.user ? { lastSeen: req.session.lastSeen, idleMin: Math.round(Number(process.env.KAVERI_IDLE_MINUTES || 15)) } : null,
      events: q("SELECT * FROM audit WHERE action LIKE 'auth.%' OR action LIKE 'security.%' OR action LIKE 'rbac.%' ORDER BY id DESC LIMIT 15").all() });
  });
  app.post('/security/users/:id/:op', ctx.requirePerm('users.manage'), ctx.handle((req, res) => {
    const u = db.getUserById(Number(req.params.id));
    if (!u) throw new sec.ValidationError('Unknown user.');
    const op = sec.v.oneOf(req.params.op, 'Operation', ['unlock', 'mfa-reset']);
    if (op === 'unlock') {
      q('UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?').run(u.id);
      ctx.audit(req, 'users.unlock', `${u.username} unlocked`);
      ctx.flash(req, 'ok', `${u.username} unlocked.`);
    } else {
      if (u.id === req.session.user.id) throw new sec.ValidationError('Reset your own MFA from the command line (npm run mfa-reset).');
      q('UPDATE users SET mfa_enabled = 0, mfa_secret = NULL, mfa_pending_secret = NULL, mfa_last_step = 0 WHERE id = ?').run(u.id);
      ctx.audit(req, 'users.mfa_reset', `${u.username} must re-enrol MFA at next sign-in`);
      ctx.flash(req, 'ok', `${u.username} will be asked to scan a new QR code at next sign-in.`);
    }
    res.redirect('/staff/security');
  }, '/staff/security'));

  // ================================================================ DB inspector (admin only)
  app.get('/admin/db', ctx.requirePerm('db.view'), (req, res) => {
    const table = Object.prototype.hasOwnProperty.call(TABLES, req.query.table) ? req.query.table : 'users';
    const meta = TABLES[table];
    // table + ORDER BY come only from the TABLES whitelist above
    const rows = q(`SELECT * FROM ${table} ORDER BY ${meta.order} LIMIT 60`).all();
    const cols = rows.length ? Object.keys(rows[0]) : q(`PRAGMA table_info(${table})`).all().map((c) => c.name);
    const snaps = (req.session.dbSnap = req.session.dbSnap || {});
    const prev = snaps[table] || null;
    const keyCol = cols.includes('id') ? 'id' : cols[0];
    const now = {};
    let changed = 0;
    const view = rows.map((r) => {
      const cells = cols.map((c) => present(table, c, r[c]));
      const h = crypto.createHash('sha1').update(JSON.stringify(cells)).digest('hex');
      const key = String(r[keyCol]);
      now[key] = h;
      const isNew = prev && !(key in prev);
      const isChanged = prev && key in prev && prev[key] !== h;
      if (isNew || isChanged) changed += 1;
      return { cells, isNew, isChanged };
    });
    const removed = prev ? Object.keys(prev).filter((k) => !(k in now)).length : 0;
    snaps[table] = now;
    const counts = Object.keys(TABLES).map((t) => ({ t, label: TABLES[t].label, n: q(`SELECT COUNT(*) c FROM ${t}`).get().c }));
    ctx.audit(req, 'db.inspect', `viewed table ${table}`);
    res.render('db', { title: 'DB inspector', table, meta, cols, view, counts, firstLook: !prev, changed, removed, dbPath: db.DB_PATH });
  });

  app.post('/admin/reset', ctx.requirePerm('demo.reset'), (req, res) => {
    db.resetDemo(ctx.actor(req));
    if (app.locals.loginLimiter) app.locals.loginLimiter.reset();
    req.session.cart = [];
    delete req.session.webhooks;
    delete req.session.threeDS;
    delete req.session.dbSnap;
    ctx.flash(req, 'ok', 'Operational data reset: risks, cloud, devices, SOC, Neom Pay, privacy and compliance tables re-seeded. Users, MFA and the audit chain were kept.');
    res.redirect('/staff');
  });
};
