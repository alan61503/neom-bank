'use strict';
// lib/mailer.js — hand-written SMTP-over-TLS client with hard guardrails.
// No real network is used: the SMTP transport is stubbed with a fake socket.
const { test } = require('node:test');
const assert = require('node:assert');
const { EventEmitter } = require('node:events');
const mailer = require('../lib/mailer');

// A fake SMTP server socket that plays the implicit-TLS conversation in memory.
function fakeTransport() {
  const captured = { commands: [], data: null, rcpt: [], mailFrom: null, user: null, pass: null };
  class Fake extends EventEmitter {
    constructor() {
      super();
      this.buf = '';
      this.dataMode = false;
      this.authStep = 0;
      this.greeted = false;
      this.on('newListener', (ev) => {
        if (ev === 'data' && !this.greeted) { this.greeted = true; queueMicrotask(() => this.reply('220 fake.smtp ESMTP ready')); }
      });
    }
    reply(line) { this.emit('data', Buffer.from(`${line}\r\n`)); }
    write(chunk) {
      this.buf += chunk.toString('utf8');
      let i;
      while ((i = this.buf.indexOf('\r\n')) >= 0) { const line = this.buf.slice(0, i); this.buf = this.buf.slice(i + 2); this.handle(line); }
      return true;
    }
    handle(line) {
      if (this.dataMode) {
        if (line === '.') { this.dataMode = false; return this.reply('250 2.0.0 Ok: queued'); }
        captured.data = captured.data == null ? line : `${captured.data}\r\n${line}`;
        return undefined;
      }
      if (this.authStep === 1) { this.authStep = 2; captured.user = line; return this.reply('334 UGFzc3dvcmQ6'); }
      if (this.authStep === 2) { this.authStep = 0; captured.pass = line; return this.reply('235 2.7.0 Authentication successful'); }
      captured.commands.push(line);
      if (/^EHLO/i.test(line)) return this.reply('250-fake.smtp\r\n250-AUTH LOGIN\r\n250 OK');
      if (/^AUTH LOGIN/i.test(line)) { this.authStep = 1; return this.reply('334 VXNlcm5hbWU6'); }
      if (/^MAIL FROM:/i.test(line)) { captured.mailFrom = line; return this.reply('250 2.1.0 Ok'); }
      if (/^RCPT TO:/i.test(line)) { captured.rcpt.push(line); return this.reply('250 2.1.5 Ok'); }
      if (/^DATA/i.test(line)) { this.dataMode = true; return this.reply('354 End data with <CR><LF>.<CR><LF>'); }
      if (/^QUIT/i.test(line)) return this.reply('221 2.0.0 Bye');
      return this.reply('250 Ok');
    }
    end() { queueMicrotask(() => this.emit('close')); }
  }
  let connected = false;
  const connect = () => { connected = true; return Promise.resolve(new Fake()); };
  return { connect, captured, wasConnected: () => connected };
}

const CFG = {
  enabled: true, host: 'smtp.test', port: 465, user: 'ops@gmail.com', pass: 'app-pw-abcd',
  from: 'Neom Bank Security <ops@gmail.com>', to: 'student@gmail.com', ehlo: 'neom.local',
};

test('mailer: REFUSES any recipient that is not NEOM_PHISH_TO (and never opens a socket)', async () => {
  const t = fakeTransport();
  await assert.rejects(
    () => mailer.send({ to: 'attacker@evil.example', subject: 'x', html: '<p>x</p>', text: 'x' }, { config: CFG, connect: t.connect }),
    (err) => { assert.strictEqual(err.code, 'RECIPIENT_NOT_ALLOWED'); assert.match(err.message, /allow-listed recipient student@gmail\.com/); return true; },
  );
  assert.strictEqual(t.wasConnected(), false, 'no connection attempted for a disallowed recipient');
});

test('mailer: refuses when SMTP is not configured', async () => {
  await assert.rejects(
    () => mailer.send({ to: 'student@gmail.com', subject: 'x', html: 'x', text: 'x' }, { config: { ...CFG, enabled: false } }),
    (err) => { assert.strictEqual(err.code, 'SMTP_DISABLED'); return true; },
  );
});

test('mailer: isConfigured() reflects the environment', () => {
  const keys = ['NEOM_SMTP_HOST', 'NEOM_SMTP_PORT', 'NEOM_SMTP_USER', 'NEOM_SMTP_PASS', 'NEOM_SMTP_FROM', 'NEOM_PHISH_TO'];
  const saved = Object.fromEntries(keys.map((k) => [k, process.env[k]]));
  try {
    for (const k of keys) delete process.env[k];
    assert.strictEqual(mailer.isConfigured(), false);
    process.env.NEOM_SMTP_HOST = 'smtp.gmail.com';
    process.env.NEOM_SMTP_PORT = '465';
    process.env.NEOM_SMTP_USER = 'me@gmail.com';
    process.env.NEOM_SMTP_PASS = 'app-password';
    process.env.NEOM_SMTP_FROM = 'Me <me@gmail.com>';
    process.env.NEOM_PHISH_TO = 'me@gmail.com';
    assert.strictEqual(mailer.isConfigured(), true);
    assert.deepStrictEqual(mailer.status(), { configured: true, to: 'me@gmail.com', host: 'smtp.gmail.com', port: 465 });
    delete process.env.NEOM_SMTP_PASS; // one missing => off
    assert.strictEqual(mailer.isConfigured(), false);
  } finally {
    for (const k of keys) { if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k]; }
  }
});

test('mailer: delivers to the allow-listed inbox over the stubbed SMTP transport', async () => {
  const t = fakeTransport();
  const r = await mailer.send(
    { to: 'student@gmail.com', from: '"Neom IT <it@neornbank.in>" <ops@gmail.com>', subject: 'Action required', html: '<p>hello world footer-exercise</p>', text: 'hello world footer-exercise' },
    { config: CFG, connect: t.connect },
  );
  assert.match(r.messageId, /^<[0-9a-f]+@neombank-awareness\.local>$/);
  assert.strictEqual(r.to, 'student@gmail.com');
  // envelope went to exactly the allow-listed address
  assert.ok(t.captured.rcpt.length === 1 && t.captured.rcpt[0].includes('student@gmail.com'));
  assert.ok(t.captured.mailFrom.includes('ops@gmail.com'));
  // AUTH LOGIN used base64 of the credentials
  assert.strictEqual(t.captured.user, Buffer.from('ops@gmail.com').toString('base64'));
  assert.strictEqual(t.captured.pass, Buffer.from('app-pw-abcd').toString('base64'));
  // message carries the proper headers and the content
  assert.match(t.captured.data, /\r\nSubject: Action required\r\n/);
  assert.match(t.captured.data, /\r\nTo: student@gmail\.com\r\n/);
  assert.match(t.captured.data, /\r\nMessage-ID: <[0-9a-f]+@neombank-awareness\.local>\r\n/);
  assert.match(t.captured.data, /neornbank\.in/); // look-alike visible in the From header
  assert.match(t.captured.data, /footer-exercise/);
});

test('mailer: buildMime produces CRLF lines and dot-stuffs leading dots', () => {
  const { message, messageId } = mailer.buildMime({ from: 'a@b.com', to: 'c@d.com', subject: 'Hi', html: '<p>ok</p>\n.hidden command', text: 'plain' });
  assert.match(messageId, /^<[0-9a-f]+@/);
  assert.ok(message.startsWith('From: a@b.com\r\n'));
  assert.ok(message.includes('\r\n..hidden command'), 'a line starting with "." is dot-stuffed to ".."');
  assert.strictEqual(message.replace(/\r\n/g, '').includes('\n'), false, 'no bare LF remains (CRLF only)');
});
