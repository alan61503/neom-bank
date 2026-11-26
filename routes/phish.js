'use strict';
/*
 * Phishing awareness exercise, red team vs blue team (Ch18, R1): compose -> gateway
 * defences -> staff mailbox -> look-alike sign-in page -> report -> SOC. Mail lives in
 * the portal's own mail store; nothing is sent over SMTP. The look-alike page NEVER
 * reads or stores the typed password: only "submitted" + a timestamp are recorded.
 */
const soc = require('../lib/soc');
const phishsim = require('../lib/phishsim');
const mailer = require('../lib/mailer');
const rb = require('../lib/redblue');

module.exports = function phishRoutes(app, ctx) {
  const { db, sec } = ctx;
  const q = (sql) => db.get().prepare(sql);

  function alert(fields) {
    const info = q(`INSERT INTO alerts (at, scenario, sid, rule, type, severity, mitre_id, mitre_name, tactic, src_ip, dst_ip, target, detail, response, block_ip, status)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(db.now(), fields.scenario, fields.sid, fields.rule, fields.type || 'signature', fields.severity,
      fields.mitre_id, fields.mitre_name, fields.tactic, fields.src_ip || null, fields.dst_ip || null, fields.target || null, fields.detail,
      fields.response || null, fields.block_ip || null, fields.status || 'open');
    const row = q('SELECT * FROM alerts WHERE id = ?').get(Number(info.lastInsertRowid));
    soc.bus.emit('alert', row);
    return row;
  }

  // ==================================================================== PHISHING CAMPAIGN
  const controlsOn = () => db.setting('phish.controls', 'on') === 'on';

  function campaignStats(id) {
    return phishsim.funnel(q('SELECT * FROM phish_messages WHERE campaign_id = ?').all(id));
  }

  // Record of a REAL email send for one campaign, kept in settings (no schema change).
  const mailOf = (cid) => { try { return JSON.parse(db.setting(`phish.mail.${cid}`) || 'null'); } catch { return null; } };

  app.get('/phish', (req, res) => {
    const campaigns = q('SELECT * FROM phish_campaigns ORDER BY id DESC').all().map((c) => ({ ...c, f: campaignStats(c.id) }));
    const employees = q('SELECT e.*, (SELECT COUNT(*) FROM phish_messages m WHERE m.employee_id = e.id AND m.folder = \'inbox\' AND m.opened_at IS NULL) unread FROM employees e ORDER BY id').all();
    res.render('phish', { title: 'Phishing campaign (red vs blue)', templates: rb.PHISH_TEMPLATES, domains: rb.SENDER_DOMAINS,
      employees, campaigns, controls: controlsOn(), mail: mailer.status(), lastMail: campaigns[0] ? mailOf(campaigns[0].id) : null });
  });

  app.post('/phish/controls', ctx.requirePerm('phish.run'), ctx.handle((req, res) => {
    const state = sec.v.oneOf(req.body.state, 'State', ['on', 'off']);
    db.setSetting('phish.controls', state);
    ctx.audit(req, 'phish.controls', `email defences switched ${state.toUpperCase()}`);
    ctx.flash(req, state === 'on' ? 'ok' : 'err', state === 'on'
      ? 'Email controls ON: DMARC enforcement, gateway scoring + quarantine, warning banners, time-of-click URL protection.'
      : 'Email controls OFF: messages are delivered as-is, with no banners, quarantine or URL checks.');
    res.redirect(req.body.back === 'campaign' && req.body.cid ? `/staff/phish/campaign/${Number(req.body.cid)}` : '/staff/phish');
  }, '/staff/phish'));

  app.post('/phish/send', ctx.requirePerm('phish.run'), ctx.handle(async (req, res) => {
    const template = sec.v.oneOf(req.body.template, 'Template', Object.keys(rb.PHISH_TEMPLATES));
    const domainKey = sec.v.oneOf(req.body.domain, 'Sender domain', Object.keys(rb.SENDER_DOMAINS));
    const fromName = sec.v.str(req.body.from_name, 'Display name', { max: 60, required: false });
    const subject = sec.v.str(req.body.subject, 'Subject', { max: 120, required: false });
    const empIds = q('SELECT id FROM employees').all().map((r) => r.id);
    let targets = Array.isArray(req.body.targets) ? req.body.targets : req.body.targets ? [req.body.targets] : empIds;
    targets = [...new Set(targets.map(String))].filter((t) => empIds.includes(t));
    if (!targets.length) throw new sec.ValidationError('Choose at least one target employee.');
    const on = controlsOn();
    const tpl = rb.PHISH_TEMPLATES[template];
    const domain = rb.SENDER_DOMAINS[domainKey].domain;
    // the raw email carries the attacker's URL; inside the portal it maps to the look-alike sign-in page
    const built = phishsim.buildRaw({ template, domainKey, fromName, subject, linkHref: `https://login.${domain}/sso?session=TRACKING_TOKEN` });
    const g = phishsim.defend(built.raw, on);
    const folder = { delivered: 'inbox', quarantined: 'quarantine', rejected: 'rejected' }[g.decision];
    const name = `${tpl.label} via ${domain}`;
    const info = q(`INSERT INTO phish_campaigns (name, template, domain_key, from_name, from_addr, subject, body, raw, controls_on, score, verdict, spf, dkim, dmarc,
      decision, reasons, banners, indicators, created_by, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
      .run(name, template, domainKey, built.fromName, built.fromAddr, built.subject, built.body, built.raw, on ? 1 : 0, g.analysis.score, g.analysis.verdict,
        g.analysis.auth.spf, g.analysis.auth.dkim, g.analysis.auth.dmarc, g.decision, JSON.stringify(g.reasons), JSON.stringify(g.banners),
        JSON.stringify(g.analysis.indicators), ctx.actor(req), db.now());
    const cid = Number(info.lastInsertRowid);
    const ins = q(`INSERT INTO phish_messages (campaign_id, employee_id, token, folder, from_name, from_addr, subject, body, link_text, delivered_at)
      VALUES (?,?,?,?,?,?,?,?,?,?)`);
    for (const t of targets) ins.run(cid, t, phishsim.token(), folder, built.fromName, built.fromAddr, built.subject, built.body, tpl.linkText, db.now());
    ctx.audit(req, 'phish.campaign_sent', `#${cid} "${name}" to ${targets.length} staff; controls ${on ? 'ON' : 'OFF'}; gateway ${g.decision} (score ${g.analysis.score})`);
    // Real email delivery (optional): only when SMTP is configured AND the gateway
    // let the message through — so the blue-team controls genuinely decide whether a
    // real email reaches the operator's own (allow-listed) inbox. On reject/quarantine
    // nothing is sent, which is the control working.
    if (mailer.isConfigured()) {
      if (g.decision === 'delivered') {
        const cfg = mailer.config();
        const mail = phishsim.buildEmail(built, mailer.addrOnly(cfg.from));
        try {
          const r = await mailer.send({ to: cfg.to, from: mail.headerFrom, subject: mail.subject, html: mail.html, text: mail.text });
          const info = { ok: true, to: r.to, messageId: r.messageId, at: db.now() };
          db.setSetting(`phish.mail.${cid}`, JSON.stringify(info));
          ctx.audit(req, 'phish.email_sent', `#${cid} real email delivered to ${r.to} ${r.messageId} via ${r.host}:${r.port}`);
        } catch (err) {
          const info = { ok: false, to: cfg.to, error: err.message, code: err.code || null, at: db.now() };
          db.setSetting(`phish.mail.${cid}`, JSON.stringify(info));
          ctx.audit(req, 'phish.email_failed', `#${cid} real email NOT sent: ${err.message}`);
        }
      } else {
        const info = { ok: false, skipped: true, decision: g.decision, to: mailer.config().to, at: db.now() };
        db.setSetting(`phish.mail.${cid}`, JSON.stringify(info));
        ctx.audit(req, 'phish.email_skipped', `#${cid} real email NOT sent: gateway ${g.decision} (controls stopped it)`);
      }
    }
    if (g.decision !== 'delivered') {
      alert({ scenario: 'phish-campaign', sid: 4000002, rule: `Phishing ${g.decision} at email gateway`, severity: 'medium', mitre_id: 'T1566.002',
        mitre_name: 'Phishing: Spearphishing Link', tactic: 'Initial Access', src_ip: '203.0.113.45', target: `campaign:${cid}`,
        detail: `${targets.length} message(s) from ${built.fromAddr} "${built.subject}" ${g.decision} — ${g.reasons[0]}`, response: 'purge', status: 'contained' });
    }
    ctx.flash(req, g.decision === 'delivered' ? 'err' : 'ok', `Campaign sent to ${targets.length} employee(s): ${g.decision.toUpperCase()} by the gateway (controls ${on ? 'ON' : 'OFF'}).`);
    res.redirect(`/staff/phish/campaign/${cid}`);
  }, '/staff/phish'));

  function campaignOr404(req, res) {
    const c = q('SELECT * FROM phish_campaigns WHERE id = ?').get(Number(req.params.id));
    if (!c) res.status(404).render('error', { title: 'Not found', message: 'No such campaign.' });
    return c;
  }

  app.get('/phish/campaign/:id', (req, res) => {
    const c = campaignOr404(req, res); if (!c) return;
    const msgs = q('SELECT m.*, e.name emp_name, e.department FROM phish_messages m JOIN employees e ON e.id = m.employee_id WHERE campaign_id = ? ORDER BY m.id').all(c.id);
    const ar = (c.raw.match(/^Authentication-Results:\s*(.*)$/m) || [])[1] || '';
    res.render('phish_campaign', { title: `Campaign #${c.id}`, c, msgs, f: phishsim.funnel(msgs), controls: controlsOn(),
      reasons: JSON.parse(c.reasons || '[]'), banners: JSON.parse(c.banners || '[]'), indicators: JSON.parse(c.indicators || '[]'),
      authHeader: ar, mail: mailer.status(), mailSent: mailOf(c.id),
      alerts: q("SELECT * FROM alerts WHERE target = ? ORDER BY id DESC").all(`campaign:${c.id}`) });
  });

  app.post('/phish/campaign/:id/:op', ctx.requirePerm('phish.run'), ctx.handle((req, res) => {
    const c = campaignOr404(req, res); if (!c) return;
    const op = sec.v.oneOf(req.params.op, 'Operation', ['simulate', 'release', 'purge']);
    const msgs = q('SELECT * FROM phish_messages WHERE campaign_id = ?').all(c.id);
    if (op === 'simulate') {
      let n = 0;
      for (const m of msgs) {
        if (m.opened_at || m.reported_at) continue;
        const r = phishsim.react(m, !!c.controls_on);
        const t = db.now();
        if (r.opened) { q('UPDATE phish_messages SET opened_at = ? WHERE id = ?').run(t, m.id); n += 1; }
        if (r.clicked) q('UPDATE phish_messages SET clicked_at = ? WHERE id = ?').run(t, m.id);
        if (r.submitted) q('UPDATE phish_messages SET submitted_at = ? WHERE id = ?').run(t, m.id);
        if (r.reported) reportMessage(m, `${m.employee_id} (modelled)`);
      }
      ctx.audit(req, 'phish.simulate', `#${c.id}: modelled reactions of ${n} recipient(s)`);
      ctx.flash(req, 'info', `Modelled the reactions of ${n} employee(s) who had not acted yet.`);
    } else if (op === 'release') {
      const r = q("UPDATE phish_messages SET folder = 'inbox' WHERE campaign_id = ? AND folder = 'quarantine'").run(c.id);
      ctx.audit(req, 'phish.release', `#${c.id}: ${r.changes} message(s) released from quarantine (with banners)`);
      ctx.flash(req, 'info', `${r.changes} message(s) released to inboxes — warning banners and URL protection still apply.`);
    } else {
      const r = q("UPDATE phish_messages SET folder = 'purged' WHERE campaign_id = ? AND folder IN ('inbox','quarantine')").run(c.id);
      ctx.audit(req, 'phish.purge', `#${c.id}: ${r.changes} message(s) purged from all mailboxes`);
      ctx.flash(req, 'ok', `${r.changes} message(s) purged from every mailbox.`);
    }
    res.redirect(`/staff/phish/campaign/${c.id}`);
  }, (req) => `/staff/phish/campaign/${Number(req.params.id) || ''}`));

  function reportMessage(m, who) {
    if (m.reported_at) return null;
    q('UPDATE phish_messages SET reported_at = ? WHERE id = ?').run(db.now(), m.id);
    db.audit(who, 'phish.reported', `message #${m.id} "${m.subject}" reported via Report-phish`);
    return alert({ scenario: 'phish-campaign', sid: 4000001, rule: 'User-reported phishing (Report-phish button)', severity: 'medium',
      mitre_id: 'T1566.002', mitre_name: 'Phishing: Spearphishing Link', tactic: 'Initial Access', src_ip: '203.0.113.45',
      target: m.campaign_id ? `campaign:${m.campaign_id}` : 'mailbox', detail: `${m.employee_id} reported "${m.subject}" from ${m.from_addr}`, response: 'purge' });
  }

  // ---- employee mailbox (victim view)
  app.get('/phish/mailbox', (req, res) => {
    const emps = q('SELECT * FROM employees ORDER BY id').all();
    const emp = emps.find((e) => e.id === req.query.emp) || emps[0];
    const folder = ['inbox', 'quarantine'].includes(req.query.folder) ? req.query.folder : 'inbox';
    const list = q('SELECT * FROM phish_messages WHERE employee_id = ? AND folder = ? ORDER BY id DESC').all(emp.id, folder);
    const counts = Object.fromEntries(q('SELECT folder, COUNT(*) n FROM phish_messages WHERE employee_id = ? GROUP BY folder').all(emp.id).map((r) => [r.folder, r.n]));
    res.render('mailbox', { title: 'Staff mailbox', emps, emp, folder, list, counts, msg: null, banners: [], campaign: null });
  });

  app.get('/phish/mailbox/:id', (req, res) => {
    const m = q('SELECT * FROM phish_messages WHERE id = ?').get(Number(req.params.id));
    if (!m || !['inbox', 'quarantine'].includes(m.folder)) return res.status(404).render('error', { title: 'Not found', message: 'Message not found (it may have been purged).' });
    if (!m.opened_at && m.folder === 'inbox') q('UPDATE phish_messages SET opened_at = ? WHERE id = ?').run(db.now(), m.id);
    const emps = q('SELECT * FROM employees ORDER BY id').all();
    const emp = emps.find((e) => e.id === m.employee_id);
    const campaign = m.campaign_id ? q('SELECT * FROM phish_campaigns WHERE id = ?').get(m.campaign_id) : null;
    const banners = campaign && campaign.controls_on ? JSON.parse(campaign.banners || '[]') : [];
    const list = q('SELECT * FROM phish_messages WHERE employee_id = ? AND folder = ? ORDER BY id DESC').all(emp.id, m.folder);
    const counts = Object.fromEntries(q('SELECT folder, COUNT(*) n FROM phish_messages WHERE employee_id = ? GROUP BY folder').all(emp.id).map((r) => [r.folder, r.n]));
    res.render('mailbox', { title: 'Staff mailbox', emps, emp, folder: m.folder, list, counts, msg: q('SELECT * FROM phish_messages WHERE id = ?').get(m.id), banners, campaign });
  });

  app.post('/phish/mailbox/:id/report', (req, res) => {
    const m = q('SELECT * FROM phish_messages WHERE id = ?').get(Number(req.params.id));
    if (!m) return res.redirect('/staff/phish/mailbox');
    const a = reportMessage(m, ctx.actor(req) === 'anonymous' ? m.employee_id : ctx.actor(req));
    ctx.flash(req, 'ok', a ? `Thanks! Reported to the SOC (alert #${a.id}). The security team can now purge it from every mailbox.` : 'Already reported — thank you.');
    res.redirect(`/staff/phish/mailbox?emp=${encodeURIComponent(m.employee_id)}`);
  });

  // ---- look-alike sign-in page of the awareness exercise (typed values are never read or stored)
  function byToken(tok) { return /^[0-9a-f]{32}$/.test(String(tok)) ? q('SELECT * FROM phish_messages WHERE token = ?').get(String(tok)) : null; }

  app.get('/phish/l/:token', (req, res) => {
    const m = byToken(req.params.token);
    if (!m || !m.campaign_id) return res.status(404).render('error', { title: 'Link expired', message: 'This link is no longer valid.' });
    if (!m.clicked_at) q('UPDATE phish_messages SET clicked_at = ? WHERE id = ?').run(db.now(), m.id);
    const c = q('SELECT * FROM phish_campaigns WHERE id = ?').get(m.campaign_id);
    db.audit(m.employee_id, 'phish.clicked', `campaign #${c.id} link opened${c.controls_on ? ' (blocked by URL protection)' : ''}`);
    if (c.controls_on) return res.render('phish_blocked', { title: 'Blocked by URL protection', c, m });
    res.render('phish_landing', { title: 'Sign in', c, m, layout: false });
  });

  app.post('/phish/l/:token', (req, res) => {
    const m = byToken(req.params.token);
    if (!m || !m.campaign_id) return res.status(404).render('error', { title: 'Link expired', message: 'This link is no longer valid.' });
    // Deliberately NOT reading req.body.password (or username): only the fact of submission is recorded.
    if (!m.submitted_at) q('UPDATE phish_messages SET submitted_at = ? WHERE id = ?').run(db.now(), m.id);
    db.audit(m.employee_id, 'phish.submitted', `campaign #${m.campaign_id}: credentials submitted on the look-alike page (values discarded, never stored)`);
    res.redirect(`/staff/phish/learn/${m.token}`);
  });

  app.get('/phish/learn/:token', (req, res) => {
    const m = byToken(req.params.token);
    if (!m || !m.campaign_id) return res.status(404).render('error', { title: 'Not found', message: 'Not found.' });
    const c = q('SELECT * FROM phish_campaigns WHERE id = ?').get(m.campaign_id);
    res.render('phish_learn', { title: 'Security awareness exercise', c, m, indicators: JSON.parse(c.indicators || '[]') });
  });
};
