'use strict';
/*
 * mailer.js — optional REAL email delivery for the phishing awareness exercise.
 *
 * A tiny hand-written SMTP-over-implicit-TLS client (node:tls only, no npm
 * dependency — consistent with the project's hand-written TOTP). It lets a
 * campaign deliver its lure as a genuine email so a demo can prove the portal
 * really sends mail and that the blue-team email-authentication controls really
 * decide whether it arrives.
 *
 * Hard guardrails (enforced here, not just documented):
 *   • Real sending is OFF unless EVERY SMTP setting is present in the
 *     environment. When off, callers fall back to the in-app mailbox, so the
 *     app works offline and the tests never touch the network.
 *   • The mailer sends to EXACTLY ONE address — NEOM_PHISH_TO, the operator's
 *     own inbox. Any attempt to send anywhere else is refused (and the caller
 *     logs it). This is a defensive security-awareness exercise (a bank testing
 *     its own staff), never a tool for mailing third parties.
 *
 * Nothing a user types on the look-alike page ever reaches this module.
 */
const tls = require('node:tls');
const crypto = require('node:crypto');

// ---------------------------------------------------------------- configuration
function env(name) {
  const v = process.env[name];
  return v == null ? '' : String(v).trim();
}

/** Read the SMTP settings from the environment (same pattern as KAVERI_* vars). */
function config() {
  const host = env('NEOM_SMTP_HOST');
  const port = Number(env('NEOM_SMTP_PORT') || 465) || 465;
  const user = env('NEOM_SMTP_USER');
  const pass = env('NEOM_SMTP_PASS');
  const from = env('NEOM_SMTP_FROM') || user;
  const to = env('NEOM_PHISH_TO');
  const ehlo = env('NEOM_SMTP_EHLO') || 'neombank-awareness.local';
  const enabled = !!(host && port && user && pass && from && to);
  return { host, port, user, pass, from, to, ehlo, enabled };
}

/** True only when every required SMTP setting is present. */
function isConfigured() { return config().enabled; }

/** A view-safe summary (never exposes the password). */
function status() {
  const c = config();
  return { configured: c.enabled, to: c.to || null, host: c.host || null, port: c.enabled ? c.port : null };
}

// ---------------------------------------------------------------- address helpers
/** Pull the bare address out of a "Display Name <addr@host>" string. */
function addrOnly(s) {
  const str = String(s || '').trim();
  const m = str.match(/<([^>]+)>/);
  return (m ? m[1] : str).trim().toLowerCase();
}

/** Normalise an address for the allow-list comparison. */
function normaliseAddr(s) { return addrOnly(s); }

/** Quote a display name so it can safely carry < > @ etc. in a header. */
function quoteDisplay(name) {
  const n = String(name || '');
  if (/^[\x20-\x7e]*$/.test(n) && !/[<>@",;:\\]/.test(n)) return n; // simple ASCII name, no quoting needed
  return `"${n.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
}

/** RFC 2047 encoded-word for a header value that contains non-ASCII. */
function encodeHeader(s) {
  const str = String(s || '');
  if (/^[\x00-\x7f]*$/.test(str)) return str;
  return `=?UTF-8?B?${Buffer.from(str, 'utf8').toString('base64')}?=`;
}

// ---------------------------------------------------------------- MIME building
function toCRLF(s) { return String(s).replace(/\r\n/g, '\n').replace(/\n/g, '\r\n'); }

/** SMTP dot-stuffing: a line that starts with '.' gets an extra '.'. */
function dotStuff(s) { return String(s).replace(/^\./, '..').replace(/\r\n\./g, '\r\n..'); }

/** Build a complete multipart/alternative (plain + HTML) message. */
function buildMime({ from, to, subject, html, text }) {
  const messageId = `<${crypto.randomBytes(16).toString('hex')}@neombank-awareness.local>`;
  const boundary = `__neom_${crypto.randomBytes(12).toString('hex')}`;
  const headers = [
    `From: ${from}`,
    `To: ${to}`,
    `Subject: ${encodeHeader(subject)}`,
    `Date: ${new Date().toUTCString()}`,
    `Message-ID: ${messageId}`,
    'MIME-Version: 1.0',
    'X-Neom-Awareness: security-awareness-exercise',
    `Content-Type: multipart/alternative; boundary="${boundary}"`,
  ];
  const body = [
    `--${boundary}`,
    'Content-Type: text/plain; charset=utf-8',
    'Content-Transfer-Encoding: 8bit',
    '',
    String(text || ''),
    `--${boundary}`,
    'Content-Type: text/html; charset=utf-8',
    'Content-Transfer-Encoding: 8bit',
    '',
    String(html || ''),
    `--${boundary}--`,
    '',
  ];
  const message = dotStuff(toCRLF([...headers, '', ...body].join('\n'))).replace(/\r\n$/, '');
  return { message, messageId };
}

// ---------------------------------------------------------------- SMTP transport
/** Default transport: an implicit-TLS socket (Gmail = smtp.gmail.com:465). */
function tlsConnect(cfg) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const sock = tls.connect(
      { host: cfg.host, port: cfg.port, servername: cfg.host, minVersion: 'TLSv1.2' },
      () => { settled = true; resolve(sock); },
    );
    sock.setTimeout(20000, () => sock.destroy(new Error('SMTP connection timed out')));
    sock.once('error', (e) => { if (!settled) { settled = true; reject(e); } });
  });
}

/**
 * Wrap a connected duplex stream as a line-oriented SMTP response reader.
 * Handles multi-line replies (e.g. the EHLO 250-… list).
 */
function lineProtocol(sock) {
  let buf = '';
  let cur = [];
  const ready = [];        // completed {code, text}
  const waiters = [];      // pending read() resolvers
  let failed = null;

  const pump = () => { while (waiters.length && ready.length) waiters.shift().resolve(ready.shift()); };
  const fail = (e) => { if (!failed) { failed = e; while (waiters.length) waiters.shift().reject(e); } };

  sock.on('data', (chunk) => {
    buf += chunk.toString('utf8');
    let nl;
    while ((nl = buf.indexOf('\n')) >= 0) {
      let line = buf.slice(0, nl); buf = buf.slice(nl + 1);
      if (line.endsWith('\r')) line = line.slice(0, -1);
      const m = line.match(/^(\d{3})([ -])(.*)$/);
      if (!m) continue;
      cur.push(m[3]);
      if (m[2] === ' ') { ready.push({ code: Number(m[1]), text: cur.join('\n') }); cur = []; pump(); }
    }
  });
  sock.on('error', fail);
  sock.on('close', () => fail(new Error('SMTP connection closed unexpectedly')));

  return {
    read() {
      return new Promise((resolve, reject) => {
        if (failed) return reject(failed);
        waiters.push({ resolve, reject });
        pump();
      });
    },
    async expect(code) {
      const r = await this.read();
      if (r.code !== code) throw new Error(`SMTP: expected ${code} but server said "${r.code} ${r.text}"`);
      return r;
    },
    async cmd(line, code) { sock.write(`${line}\r\n`); return this.expect(code); },
    async data(payload, code) { sock.write(payload); sock.write('\r\n.\r\n'); return this.expect(code); },
    end() { try { sock.end(); } catch { /* ignore */ } },
  };
}

const b64 = (s) => Buffer.from(String(s), 'utf8').toString('base64');

/** Run the full SMTP conversation over an already-connected socket. */
async function converse(cfg, envelope, io) {
  await io.expect(220);
  await io.cmd(`EHLO ${cfg.ehlo}`, 250);
  await io.cmd('AUTH LOGIN', 334);
  await io.cmd(b64(cfg.user), 334);
  await io.cmd(b64(cfg.pass), 235);
  await io.cmd(`MAIL FROM:<${envelope.mailFrom}>`, 250);
  await io.cmd(`RCPT TO:<${envelope.rcptTo}>`, 250);
  await io.cmd('DATA', 354);
  await io.data(envelope.data, 250);
  try { await io.cmd('QUIT', 221); } catch { /* QUIT ack is optional */ }
}

// ---------------------------------------------------------------- public API
/**
 * Send ONE real email. Resolves { messageId, to, host, port } or rejects.
 * @param {{to:string, from?:string, subject:string, html:string, text:string}} mail
 * @param {{config?:object, connect?:function}} deps  inject for tests (no network).
 */
async function send(mail, deps = {}) {
  const cfg = deps.config || config();
  if (!cfg.enabled) { const e = new Error('Real email delivery is not configured (SMTP settings missing).'); e.code = 'SMTP_DISABLED'; throw e; }

  // GUARDRAIL: refuse any recipient that is not the single allow-listed inbox.
  const want = normaliseAddr(mail && mail.to);
  const allow = normaliseAddr(cfg.to);
  if (!want || !allow || want !== allow) {
    const e = new Error(`Refusing to send: "${(mail && mail.to) || '(none)'}" is not the allow-listed recipient ${cfg.to || '(unset)'} (NEOM_PHISH_TO).`);
    e.code = 'RECIPIENT_NOT_ALLOWED';
    throw e;
  }

  const { message, messageId } = buildMime({
    from: mail.from || cfg.from,
    to: cfg.to,
    subject: mail.subject,
    html: mail.html,
    text: mail.text,
  });
  const envelope = { mailFrom: addrOnly(cfg.from) || addrOnly(cfg.user), rcptTo: allow, data: message };

  const connect = deps.connect || (() => tlsConnect(cfg));
  const sock = await connect();
  const io = lineProtocol(sock);
  try {
    await converse(cfg, envelope, io);
  } finally {
    io.end();
  }
  return { messageId, to: cfg.to, host: cfg.host, port: cfg.port };
}

module.exports = {
  config, isConfigured, status,
  send, buildMime, addrOnly, quoteDisplay, encodeHeader, dotStuff,
  // exported for tests / transport injection
  lineProtocol, converse,
};
