'use strict';
/*
 * phishsim.js — phishing awareness exercise engine (Ch18, risk R1), red team vs blue team.
 * Builds a raw phishing email from a template, runs it through the blue-team
 * defences (SPF/DKIM/DMARC via lib/email.js, the phishing analyzer score, the
 * secure-email-gateway decision) and decides delivery per employee. Everything
 * is stored in the portal's own mail store (SQLite): nothing is sent over SMTP and
 * the landing page never stores what a user types.
 */
const crypto = require('node:crypto');
const email = require('./email');
const phishing = require('./phishing');
const { SENDER_DOMAINS, PHISH_TEMPLATES } = require('./redblue');

/** Authentication results the receiving gateway would compute for this sender. */
function authResults(domainKey) {
  const d = SENDER_DOMAINS[domainKey].domain;
  if (domainKey === 'spoof') {
    return `mx.neombank.in; spf=fail (sender IP 203.0.113.45 not authorised) smtp.mailfrom=${d}; dkim=none; dmarc=fail (p=reject dis=reject) header.from=${d}`;
  }
  if (domainKey === 'freemail') return `mx.neombank.in; spf=pass smtp.mailfrom=${d}; dkim=pass header.d=${d}; dmarc=pass header.from=${d}`;
  // attacker owns the look-alike domain, so SPF can pass, but there is no DKIM alignment or DMARC policy
  return `mx.neombank.in; spf=pass smtp.mailfrom=${d}; dkim=none; dmarc=none header.from=${d}`;
}

function buildRaw({ template, domainKey, fromName, subject, body, linkHref }) {
  const t = PHISH_TEMPLATES[template];
  const d = SENDER_DOMAINS[domainKey].domain;
  const name = fromName || t.fromName;
  const subj = subject || t.subject;
  const text = body || t.body;
  const raw = `From: "${name}" <${t.local}@${d}>
Reply-To: ${t.local}.desk@freemail.example
To: staff@neombank.in
Subject: ${subj}
Authentication-Results: ${authResults(domainKey)}
Content-Type: text/html

${text.split('\n').map((l) => `<p>${l}</p>`).join('\n')}
<p><a href="${linkHref}">${t.linkText}</a></p>`;
  return { raw, fromName: name, fromAddr: `${t.local}@${d}`, subject: subj, body: text, linkText: t.linkText };
}

/**
 * Blue-team evaluation at the gateway.
 * @returns {{auth, analysis, decision:'rejected'|'quarantined'|'delivered', banners:string[], reasons:string[]}}
 */
function defend(raw, controlsOn) {
  const ar = (raw.match(/^Authentication-Results:\s*(.*)$/m) || [])[1] || '';
  const auth = email.analyse(`Authentication-Results: ${ar}`);
  const analysis = phishing.analyse(raw);
  const reasons = [];
  const banners = [];
  let decision = 'delivered';
  if (!controlsOn) {
    reasons.push('Controls OFF: no DMARC enforcement, no gateway scoring, no banners, no URL rewriting.');
    return { auth, analysis, decision, banners, reasons };
  }
  if (auth.dmarc.present && auth.dmarc.result === 'fail' && auth.dmarc.policy === 'reject') {
    decision = 'rejected';
    reasons.push('DMARC fail with p=reject: the gateway refused the message at SMTP time (never delivered).');
  } else if (analysis.score >= 60) {
    decision = 'quarantined';
    reasons.push(`Gateway phishing score ${analysis.score}/100 ≥ 60: held in quarantine for the SOC.`);
  } else {
    reasons.push(`Gateway phishing score ${analysis.score}/100: delivered with warnings.`);
  }
  const from = analysis.from;
  if (from.domain && from.domain !== 'neombank.in') banners.push('EXTERNAL SENDER: this message came from outside Neom Bank. Be careful with links and attachments.');
  if (['lookalike', 'homograph', 'brand'].includes(analysis.fromCheck.kind)) banners.push(`LOOK-ALIKE DOMAIN: ${analysis.fromCheck.detail}.`);
  if (analysis.indicators.some((i) => i.title === 'Display-name spoofing')) banners.push(`DISPLAY NAME MISMATCH: "${from.display}" is not sent from a neombank.in address.`);
  if (analysis.score >= 25) banners.push('SUSPICIOUS: links in this message are rewritten and checked at click time.');
  return { auth, analysis, decision, banners, reasons };
}

const esc = (s) => String(s == null ? '' : s)
  .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

/**
 * Build the body of the REAL email for a campaign (when SMTP delivery is on).
 * The look-alike sender is shown as the visible From display-name and repeated
 * in the body as teaching content; a clear, non-deceptive footer identifies the
 * message as a Neom Bank security-awareness exercise delivered to the operator's
 * own inbox. Returns { headerFrom, subject, html, text }.
 * @param {{fromName,fromAddr,subject,body,linkText}} built  from buildRaw()
 * @param {string} realFromAddr  the authenticated Gmail address the SMTP envelope uses
 */
function buildEmail(built, realFromAddr) {
  // visible From: the look-alike identity as the display name, deliverable via the Gmail account
  const headerFrom = `"${String(built.fromName).replace(/\\/g, '\\\\').replace(/"/g, '\\"')} <${built.fromAddr}>" <${realFromAddr}>`;
  const bodyLines = String(built.body).split('\n');
  const footer = 'This message was delivered to your own inbox as part of a Neom Bank security-awareness exercise. '
    + 'It is NOT a real request and no action is needed. Neom Bank never asks for your password or OTP by email. '
    + 'If a message like this arrives unexpectedly, do not click — use the Report-phish button.';
  const html = `<!doctype html><html><body style="margin:0;background:#f4f6fb;font-family:Segoe UI,Arial,sans-serif;color:#13213b">
  <div style="max-width:560px;margin:0 auto;padding:24px 16px">
    <div style="background:#0b1f3a;color:#fff;padding:16px 20px;border-radius:10px 10px 0 0">
      <span style="display:inline-block;width:26px;height:26px;background:#c9a227;color:#0b1f3a;border-radius:6px;text-align:center;line-height:26px;font-weight:700;margin-right:8px">N</span>
      <span style="font-size:18px;font-weight:700;vertical-align:middle">Neom Bank</span>
    </div>
    <div style="background:#fff;border:1px solid #e2e7f1;border-top:0;padding:20px;border-radius:0 0 10px 10px">
      <p style="margin:0 0 6px;font-size:13px;color:#6b7691">Apparent sender: <b>${esc(built.fromName)}</b> &lt;${esc(built.fromAddr)}&gt;</p>
      <h2 style="margin:4px 0 14px;font-size:19px;color:#0b1f3a">${esc(built.subject)}</h2>
      ${bodyLines.map((l) => `<p style="margin:0 0 10px;font-size:15px;line-height:1.5">${esc(l)}</p>`).join('\n      ')}
      <p style="margin:16px 0"><a href="${esc(built.linkText)}" style="background:#0b1f3a;color:#fff;text-decoration:none;padding:10px 18px;border-radius:7px;font-weight:600;display:inline-block">${esc(built.linkText)}</a></p>
      <p style="margin:18px 0 0;padding:12px 14px;background:#fff8e6;border:1px solid #efd98a;border-radius:8px;font-size:12px;color:#5b4a12">${esc(footer)}</p>
    </div>
  </div>
</body></html>`;
  const text = `Apparent sender: ${built.fromName} <${built.fromAddr}>\n\n${built.subject}\n\n${built.body}\n\nLink shown: ${built.linkText}\n\n---\n${footer}`;
  return { headerFrom, subject: built.subject, html, text };
}

function token() { return crypto.randomBytes(16).toString('hex'); }

/** Deterministic pseudo-random number in [0,1) from a token and a salt (for modelled staff reactions). */
function prand(tok, salt) {
  return crypto.createHash('sha256').update(`${tok}:${salt}`).digest().readUInt32BE(0) / 2 ** 32;
}

/**
 * Model staff behaviour for one delivered message. Returns the actions taken.
 * Controls ON lower the click rate (banners) and block the landing page (URL protection).
 */
function react(msg, controlsOn) {
  if (msg.folder !== 'inbox') return {};
  const out = {};
  if (prand(msg.token, 'open') < 0.85) out.opened = true; else return out;
  const clickP = controlsOn ? 0.15 : 0.45;
  if (prand(msg.token, 'click') < clickP) out.clicked = true;
  if (out.clicked && !controlsOn && prand(msg.token, 'submit') < 0.65) out.submitted = true;
  const reportP = controlsOn ? 0.55 : 0.15;
  if (prand(msg.token, 'report') < reportP) out.reported = true;
  return out;
}

function funnel(msgs) {
  const n = msgs.length;
  const c = (k) => msgs.filter((m) => m[k]).length;
  const delivered = msgs.filter((m) => m.folder === 'inbox').length;
  const pct = (x) => (n ? Math.round((x / n) * 100) : 0);
  const f = { sent: n, delivered, quarantined: msgs.filter((m) => m.folder === 'quarantine').length,
    rejected: msgs.filter((m) => m.folder === 'rejected').length,
    opened: c('opened_at'), clicked: c('clicked_at'), submitted: c('submitted_at'), reported: c('reported_at') };
  f.rates = { delivered: pct(f.delivered), opened: pct(f.opened), clicked: pct(f.clicked), submitted: pct(f.submitted), reported: pct(f.reported) };
  return f;
}

module.exports = { authResults, buildRaw, buildEmail, defend, token, react, funnel, prand };
