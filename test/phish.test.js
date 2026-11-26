'use strict';
// Red team vs blue team: phishing awareness campaign over HTTP.
const { test, before, after } = require('node:test');
const assert = require('node:assert');
const { setup } = require('./helpers');

const ctx = setup('phish');
let admin;
before(async () => { await ctx.start(); admin = await ctx.client().login('admin'); });
after(() => ctx.stop());
const q = (sql, ...a) => ctx.db.get().prepare(sql).all(...a);

const TYPED_PASSWORD = 'Sup3r-Secret-Typed-Pa55word!';
let offCampaign;

test('phishing, controls OFF: the look-alike lure lands in every inbox with no banners', async () => {
  await admin.post('/staff/phish/controls', { state: 'off' });
  const r = await admin.post('/staff/phish/send', { template: 'password', domain: 'lookalike', targets: ['E1', 'E2', 'E3'] });
  assert.match(r.location, /^\/staff\/phish\/campaign\/\d+$/);
  offCampaign = Number(r.location.split('/').pop());
  const msgs = q('SELECT * FROM phish_messages WHERE campaign_id = ?', offCampaign);
  assert.strictEqual(msgs.length, 3);
  assert.ok(msgs.every((m) => m.folder === 'inbox'));
  assert.strictEqual(q('SELECT decision FROM phish_campaigns WHERE id = ?', offCampaign)[0].decision, 'delivered');
  const box = await ctx.client().get(`/staff/phish/mailbox/${msgs[0].id}`);
  assert.match(box.text, /expires today/);
  assert.ok(!/mail-banner/.test(box.text), 'no warning banners with controls off');
  assert.ok(q('SELECT opened_at FROM phish_messages WHERE id = ?', msgs[0].id)[0].opened_at);
});

test('phishing landing page: click is recorded; submitted credentials are NEVER stored', async () => {
  const m = q('SELECT * FROM phish_messages WHERE campaign_id = ? AND employee_id = ?', offCampaign, 'E1')[0];
  const victim = ctx.client();
  const land = await victim.get(`/staff/phish/l/${m.token}`);
  assert.strictEqual(land.status, 200);
  assert.match(land.text, /Sign in/i);
  assert.ok(q('SELECT clicked_at FROM phish_messages WHERE id = ?', m.id)[0].clicked_at);
  const r = await victim.post(`/staff/phish/l/${m.token}`, { username: 'priya.sharma@neombank.in', password: TYPED_PASSWORD });
  assert.strictEqual(r.location, `/staff/phish/learn/${m.token}`);
  assert.ok(q('SELECT submitted_at FROM phish_messages WHERE id = ?', m.id)[0].submitted_at);
  // search EVERY table for the typed password
  const tables = q("SELECT name FROM sqlite_master WHERE type = 'table'").map((t) => t.name);
  for (const t of tables) {
    const dump = JSON.stringify(q(`SELECT * FROM ${t}`));
    assert.ok(!dump.includes(TYPED_PASSWORD), `password found in table ${t}`);
  }
  const learn = await victim.get(`/staff/phish/learn/${m.token}`);
  assert.match(learn.text, /Security awareness exercise/);
  assert.match(learn.text, /Look-alike sender domain/);
});

test('phishing: Report-phish raises a SOC alert and the SOC can purge the campaign', async () => {
  const m = q('SELECT * FROM phish_messages WHERE campaign_id = ? AND employee_id = ?', offCampaign, 'E2')[0];
  const emp = ctx.client();
  await emp.get(`/staff/phish/mailbox/${m.id}`);
  await emp.post(`/staff/phish/mailbox/${m.id}/report`);
  assert.ok(q('SELECT reported_at FROM phish_messages WHERE id = ?', m.id)[0].reported_at);
  const a = q('SELECT * FROM alerts WHERE sid = 4000001 ORDER BY id DESC LIMIT 1')[0];
  assert.ok(a);
  assert.strictEqual(a.mitre_id, 'T1566.002');
  await admin.post(`/staff/phish/campaign/${offCampaign}/purge`);
  assert.strictEqual(q("SELECT COUNT(*) c FROM phish_messages WHERE campaign_id = ? AND folder = 'inbox'", offCampaign)[0].c, 0);
});

test('phishing, controls ON: exact-domain spoof is REJECTED by DMARC; look-alike is QUARANTINED', async () => {
  await admin.post('/staff/phish/controls', { state: 'on' });
  const r1 = await admin.post('/staff/phish/send', { template: 'invoice', domain: 'spoof', targets: ['E1', 'E8'] });
  const c1 = Number(r1.location.split('/').pop());
  assert.strictEqual(q('SELECT decision FROM phish_campaigns WHERE id = ?', c1)[0].decision, 'rejected');
  assert.ok(q('SELECT folder FROM phish_messages WHERE campaign_id = ?', c1).every((m) => m.folder === 'rejected'));
  const r2 = await admin.post('/staff/phish/send', { template: 'password', domain: 'lookalike', targets: ['E4', 'E5'] });
  const c2 = Number(r2.location.split('/').pop());
  assert.strictEqual(q('SELECT decision FROM phish_campaigns WHERE id = ?', c2)[0].decision, 'quarantined');
  assert.ok(q('SELECT COUNT(*) c FROM alerts WHERE sid = 4000002')[0].c >= 2);
  const dash = await admin.get(`/staff/phish/campaign/${c2}`);
  assert.match(dash.text, /QUARANTINED/);
  assert.match(dash.text, /dmarc=/);
  // quarantined copies show banners and have no live link
  const m = q('SELECT * FROM phish_messages WHERE campaign_id = ? LIMIT 1', c2)[0];
  const view = await ctx.client().get(`/staff/phish/mailbox/${m.id}`);
  assert.match(view.text, /EXTERNAL SENDER/);
  assert.match(view.text, /link disabled in quarantine/);
  // released copies keep URL protection: clicking is blocked, not a credential page
  await admin.post(`/staff/phish/campaign/${c2}/release`);
  const blocked = await ctx.client().get(`/staff/phish/l/${m.token}`);
  assert.match(blocked.text, /Blocked: suspected phishing site/);
});

test('phishing: campaign dashboard funnel + simulated staff reactions', async () => {
  await admin.post('/staff/phish/controls', { state: 'off' });
  const r = await admin.post('/staff/phish/send', { template: 'parcel', domain: 'brand' });
  const cid = Number(r.location.split('/').pop());
  await admin.post(`/staff/phish/campaign/${cid}/simulate`);
  const msgs = q('SELECT * FROM phish_messages WHERE campaign_id = ?', cid);
  assert.strictEqual(msgs.length, 8, 'all employees targeted by default');
  assert.ok(msgs.some((m) => m.opened_at));
  const page = await admin.get(`/staff/phish/campaign/${cid}`);
  assert.match(page.text, /Typed password/);
});

test('phishing: no SMTP config -> in-app mailbox only, no real email attempted or recorded', async () => {
  const mailer = require('../lib/mailer');
  assert.strictEqual(mailer.isConfigured(), false, 'tests must never have SMTP configured (no network)');
  await admin.post('/staff/phish/controls', { state: 'off' });
  const r = await admin.post('/staff/phish/send', { template: 'password', domain: 'lookalike', targets: ['E1', 'E2'] });
  const cid = Number(r.location.split('/').pop());
  const msgs = q('SELECT * FROM phish_messages WHERE campaign_id = ?', cid);
  assert.ok(msgs.length === 2 && msgs.every((m) => m.folder === 'inbox'), 'lure lands in the in-app mailbox');
  // the real-email record is only written when SMTP is configured
  assert.strictEqual(ctx.db.setting(`phish.mail.${cid}`), null, 'no mail delivery record without SMTP config');
});

test('phishing: live funnel counts reflect sends, and update after modelled reactions', async () => {
  await admin.post('/staff/phish/controls', { state: 'off' });
  const r = await admin.post('/staff/phish/send', { template: 'password', domain: 'lookalike', targets: ['E1', 'E2', 'E3'] });
  const cid = Number(r.location.split('/').pop());
  const j1 = JSON.parse((await admin.get(`/staff/api/phish/campaign/${cid}`)).text);
  assert.strictEqual(j1.f.sent, 3);
  assert.strictEqual(j1.f.delivered, 3);
  assert.strictEqual(j1.f.clicked, 0);
  await admin.post(`/staff/phish/campaign/${cid}/simulate`);
  const j2 = JSON.parse((await admin.get(`/staff/api/phish/campaign/${cid}`)).text);
  assert.ok(j2.f.opened >= j1.f.opened && j2.f.opened <= 3, 'opened count moves within bounds');
  assert.strictEqual(j2.f.sent, 3);
});

test('phishing: only admin can run campaigns; mailbox is viewable', async () => {
  const v = await ctx.client().login('viewer');
  assert.strictEqual((await v.post('/staff/phish/send', { template: 'password', domain: 'lookalike' })).status, 403);
  assert.strictEqual((await v.get('/staff/phish/mailbox')).status, 200);
});
