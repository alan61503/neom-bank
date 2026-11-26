'use strict';
/*
 * Red vs Blue: one landing page for the live attack demonstrations, with a scoreboard
 * computed from what actually happened on this server (audit log, alerts, phishing
 * messages, users table). The JSON endpoints are polled by public/js/attack.js and the
 * phishing pages so the counters move while the presenter (or a demo script) attacks.
 */
const sqli = require('../lib/sqli');

module.exports = function attackRoutes(app, ctx) {
  const { db } = ctx;
  const q = (sql) => db.get().prepare(sql);
  const n = (sql, ...a) => q(sql).get(...a).n || 0;

  function phishScore() {
    const sent = n('SELECT COUNT(*) n FROM phish_messages WHERE campaign_id IS NOT NULL');
    const stopped = n("SELECT COUNT(*) n FROM phish_messages WHERE campaign_id IS NOT NULL AND folder IN ('quarantine','rejected')");
    const submitted = n('SELECT COUNT(*) n FROM phish_messages WHERE campaign_id IS NOT NULL AND submitted_at IS NOT NULL');
    const reported = n('SELECT COUNT(*) n FROM phish_messages WHERE campaign_id IS NOT NULL AND reported_at IS NOT NULL');
    const urlBlocked = n("SELECT COUNT(*) n FROM audit WHERE action = 'phish.clicked' AND detail LIKE '%blocked by URL protection%'");
    return { attempted: sent, blocked: stopped + urlBlocked, succeeded: submitted, reported };
  }

  function sqliScore() {
    const reached = n("SELECT COUNT(*) n FROM audit WHERE action = 'lab.sqli_request'");
    const leaked = n("SELECT COUNT(*) n FROM audit WHERE action = 'lab.sqli_request' AND detail LIKE '%LEAKED%'");
    const dropped = n("SELECT COUNT(*) n FROM audit WHERE action = 'lab.sqli_dropped'");
    const waf = n("SELECT COUNT(*) n FROM alerts WHERE scenario = 'sqli-lab' AND detail LIKE 'WAF BLOCKED%'");
    return { attempted: reached + dropped + waf, blocked: reached - leaked + dropped + waf, succeeded: leaked };
  }

  function bruteScore() {
    const failed = n("SELECT COUNT(*) n FROM audit WHERE action IN ('auth.login_failed','auth.lockout','auth.locked_attempt','auth.rate_limited')");
    const stopped = n("SELECT COUNT(*) n FROM audit WHERE action IN ('auth.lockout','auth.locked_attempt','auth.rate_limited')");
    const runs = q("SELECT COALESCE(SUM(events),0) e, COALESCE(SUM(dropped),0) d FROM soc_runs WHERE scenario IN ('bruteforce','stuffing')").get();
    const success = n('SELECT COUNT(*) n FROM alerts WHERE sid = 1000003');
    return { attempted: failed + runs.e, blocked: stopped + runs.d, succeeded: success };
  }

  function state() {
    const phishing = phishScore();
    const sql = sqliScore();
    const brute = bruteScore();
    const total = ['attempted', 'blocked', 'succeeded'].reduce((o, k) => ({ ...o, [k]: phishing[k] + sql[k] + brute[k] }), {});
    return {
      at: db.now(), total, phishing, sqli: sql, brute,
      defences: {
        phishControls: db.setting('phish.controls', 'on') === 'on',
        sqliBuild: db.setting('sqli.build', 'vulnerable'),
        sqliWaf: db.setting('sqli.waf', 'off') === 'on',
        attackerBlocked: !!q('SELECT id FROM fw_dynamic WHERE ip = ?').get(require('./sqli').ATTACKER_IP),
        lockedAccounts: n('SELECT COUNT(*) n FROM users WHERE locked_until IS NOT NULL AND locked_until > ?', db.now()),
      },
      openAlerts: n("SELECT COUNT(*) n FROM alerts WHERE status = 'open'"),
    };
  }

  app.get('/attack', (req, res) => {
    const s = state();
    res.render('attack', { title: 'Red vs Blue', s, sandboxTables: sqli.tables(),
      recent: q("SELECT * FROM alerts WHERE scenario IN ('sqli-lab','phish-campaign','bruteforce','stuffing') OR sid IN (1000002,1000003,1000004,1000005,4000001,4000002) ORDER BY id DESC LIMIT 8").all() });
  });

  app.get('/api/attack/score', (req, res) => res.json({ ok: true, ...state() }));

  // live funnel for one phishing campaign (polled by the campaign and phishing pages)
  app.get('/api/phish/campaign/:id', (req, res) => {
    const c = q('SELECT id, decision, controls_on FROM phish_campaigns WHERE id = ?').get(Number(req.params.id));
    if (!c) return res.status(404).json({ ok: false, error: 'No such campaign' });
    const msgs = q('SELECT * FROM phish_messages WHERE campaign_id = ?').all(c.id);
    const f = require('../lib/phishsim').funnel(msgs);
    return res.json({ ok: true, id: c.id, decision: c.decision, controls: !!c.controls_on, f });
  });
};
