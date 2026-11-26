'use strict';
/*
 * phishing.js — phishing analyzer for raw emails (Ch18, report §4.1).
 * Parses headers and body of a pasted message and scores indicators:
 * lookalike / punycode (homograph) domains, display-name spoofing, Reply-To
 * mismatch, link text vs. href mismatch, IP-literal / shortened / plain-HTTP
 * links, urgency and credential/payment requests, risky attachments and the
 * SPF/DKIM/DMARC results. Purely string analysis; no link is ever fetched.
 */
const { domainToUnicode } = require('node:url');
const email = require('./email');

const TRUSTED = 'neombank.in';
const BRAND = 'neombank';
const SHORTENERS = ['bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'is.gd', 'cutt.ly', 'rb.gy'];
const RISKY_EXT = ['exe', 'scr', 'js', 'vbs', 'bat', 'cmd', 'ps1', 'iso', 'img', 'html', 'htm', 'hta', 'docm', 'xlsm', 'zip', 'rar', 'lnk', 'msi'];
const URGENCY = ['urgent', 'immediately', 'within 24 hours', 'today itself', 'suspended', 'will be locked', 'expires today',
  'final notice', 'act now', 'action required', 'failure to', 'confidential', 'do not call'];
const ASKS = ['password', 'otp', 'card details', 'cvv', 'bank details', 'beneficiary', 'kyc', 'verify your', 'login to keep', 'pin'];
// common confusables -> ASCII (Cyrillic/Greek lookalikes and digit swaps)
const CONFUSABLE = { 'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y', 'х': 'x', 'і': 'i', 'ӏ': 'l', 'ο': 'o', 'α': 'a', 'ν': 'v', 'κ': 'k' };

function levenshtein(a, b) {
  const dp = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
  for (let j = 1; j <= b.length; j++) dp[0][j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    }
  }
  return dp[a.length][b.length];
}

function skeleton(s) {
  return [...s].map((ch) => CONFUSABLE[ch] || ch).join('')
    .replace(/0/g, 'o').replace(/1/g, 'l').replace(/3/g, 'e').replace(/5/g, 's').replace(/rn/g, 'm').replace(/[-_]/g, '');
}

/** Classify a domain relative to the bank's real domain. */
function domainCheck(domain) {
  const d = String(domain || '').toLowerCase().replace(/\.$/, '');
  if (!d) return { kind: 'none' };
  if (d === TRUSTED || d.endsWith(`.${TRUSTED}`)) return { kind: 'trusted', domain: d };
  const unicode = d.includes('xn--') ? domainToUnicode(d) : d;
  // registrable label: drop the public suffix (.in, .co.in, .com, .example …) and keep the last remaining label
  const parts = unicode.replace(/\.(co|org|net|gov|ac)\.in$/, '.in').split('.');
  const label = parts.length > 1 ? parts[parts.length - 2] : parts[0];
  const sk = skeleton(label);
  if (d.includes('xn--') && (sk === BRAND || levenshtein(sk, BRAND) <= 1)) {
    return { kind: 'homograph', domain: d, unicode, detail: `punycode ${d} renders as "${unicode}", a look-alike of ${TRUSTED}` };
  }
  if (sk === BRAND || levenshtein(sk, BRAND) <= 2) {
    return { kind: 'lookalike', domain: d, unicode, detail: `${d} differs from ${TRUSTED} by ${levenshtein(label, BRAND)} character(s) (${label} vs ${BRAND})` };
  }
  if (label.includes('neom')) return { kind: 'brand', domain: d, detail: `${d} contains the brand name but is not ${TRUSTED}` };
  return { kind: 'other', domain: d };
}

function parse(raw) {
  const text = String(raw || '').replace(/\r\n/g, '\n');
  const split = text.indexOf('\n\n');
  const headPart = split >= 0 ? text.slice(0, split) : text;
  const body = split >= 0 ? text.slice(split + 2) : '';
  const headers = {};
  let last = null;
  for (const line of headPart.split('\n')) {
    if (/^\s/.test(line) && last) { headers[last] += ` ${line.trim()}`; continue; }
    const m = line.match(/^([A-Za-z-]+):\s*(.*)$/);
    if (m) { last = m[1].toLowerCase(); headers[last] = headers[last] ? `${headers[last]} ${m[2]}` : m[2]; }
  }
  return { headers, body };
}

function parseAddress(v) {
  const s = String(v || '').trim();
  const m = s.match(/^\s*"?([^"<]*?)"?\s*<([^>]+)>/);
  const addr = (m ? m[2] : s).trim().toLowerCase();
  return { display: m ? m[1].trim() : '', address: addr, domain: addr.includes('@') ? addr.split('@')[1] : '' };
}

function hostOf(url) {
  const m = String(url).match(/^[a-z]+:\/\/([^/:?#\s]+)/i);
  return m ? m[1].toLowerCase() : null;
}

function extractLinks(body) {
  const links = [];
  const re = /<a\s[^>]*href\s*=\s*["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi;
  let m;
  while ((m = re.exec(body)) !== null) links.push({ href: m[1].trim(), text: m[2].replace(/<[^>]+>/g, '').trim() });
  const stripped = body.replace(re, ' ');
  for (const u of stripped.match(/https?:\/\/[^\s"'<>]+/gi) || []) links.push({ href: u, text: u });
  return links;
}

/**
 * Analyse a raw email. Returns {score, verdict, indicators[], from, links[], attachments[], auth}.
 */
function analyse(raw) {
  const { headers, body } = parse(raw);
  const indicators = [];
  const add = (weight, category, title, detail) => indicators.push({ weight, category, title, detail });

  const from = parseAddress(headers.from);
  const replyTo = headers['reply-to'] ? parseAddress(headers['reply-to']) : null;
  const fromCheck = domainCheck(from.domain);

  // ---- sender identity
  if (fromCheck.kind === 'homograph') add(35, 'Sender', 'Homograph (punycode) sender domain', fromCheck.detail);
  else if (fromCheck.kind === 'lookalike') add(30, 'Sender', 'Look-alike sender domain', fromCheck.detail);
  else if (fromCheck.kind === 'brand') add(20, 'Sender', 'Brand name inside a different domain', fromCheck.detail);
  if (from.display && /neom|cfo|ceo|helpdesk|service desk|payroll|it support|kyc/i.test(from.display) && fromCheck.kind !== 'trusted') {
    add(20, 'Sender', 'Display-name spoofing', `Display name "${from.display}" claims to be Neom Bank, but the address is ${from.address}`);
  }
  if (replyTo && replyTo.domain && replyTo.domain !== from.domain) {
    add(15, 'Sender', 'Reply-To differs from From', `Replies would go to ${replyTo.address}, not ${from.address}`);
  }

  // ---- authentication results
  const ar = headers['authentication-results'] || '';
  const auth = { spf: (ar.match(/spf=(\w+)/i) || [])[1] || null, dkim: (ar.match(/dkim=(\w+)/i) || [])[1] || null,
    dmarc: (ar.match(/dmarc=(\w+)/i) || [])[1] || null };
  const parsed = ar ? email.analyse(`Authentication-Results: ${ar}`) : null;
  if (auth.dmarc && /fail/i.test(auth.dmarc)) add(25, 'Authentication', 'DMARC fail', 'The From domain did not pass aligned SPF or DKIM.');
  else if (auth.dmarc && /none/i.test(auth.dmarc) && fromCheck.kind !== 'trusted') add(10, 'Authentication', 'No DMARC protection', `${from.domain} publishes no enforcing DMARC policy.`);
  if (auth.spf && /fail/i.test(auth.spf)) add(10, 'Authentication', `SPF ${auth.spf}`, 'The sending server is not authorised by the domain\'s SPF record.');
  if (auth.dkim && /(none|fail)/i.test(auth.dkim)) add(5, 'Authentication', `DKIM ${auth.dkim}`, 'The message is not signed by the claimed domain.');

  // ---- links
  const links = extractLinks(body).map((l) => {
    const host = hostOf(l.href);
    const textHost = hostOf(l.text) || (/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(l.text) ? l.text.toLowerCase() : null);
    const issues = [];
    if (textHost && host && textHost !== host) {
      issues.push('text/href mismatch');
      add(25, 'Links', 'Link text does not match its destination', `Shows "${l.text}" but goes to ${l.href}`);
    }
    if (host && /^\d{1,3}(\.\d{1,3}){3}$/.test(host)) { issues.push('IP address'); add(15, 'Links', 'Link to a raw IP address', l.href); }
    if (host && SHORTENERS.includes(host)) { issues.push('URL shortener'); add(10, 'Links', 'URL shortener hides the destination', l.href); }
    if (/^http:\/\//i.test(l.href)) { issues.push('plain HTTP'); add(5, 'Links', 'Unencrypted http:// link', l.href); }
    const hc = domainCheck(host);
    if (['lookalike', 'homograph'].includes(hc.kind)) { issues.push(hc.kind); add(20, 'Links', 'Link to a look-alike domain', hc.detail); }
    return { ...l, host, issues };
  });

  // ---- language
  const lower = `${headers.subject || ''}\n${body}`.toLowerCase();
  const urg = URGENCY.filter((w) => lower.includes(w));
  if (urg.length) add(Math.min(20, urg.length * 5), 'Language', 'Urgency / pressure', `Phrases: ${urg.map((w) => `"${w}"`).join(', ')}`);
  // ignore reassurance sentences such as "we will never ask for your OTP"
  const asking = lower.split(/[.!?\n]/).filter((s) => !/\bnever\b|\bdo not share\b/.test(s)).join('\n');
  const asks = ASKS.filter((w) => new RegExp(`\\b${w}\\b`).test(asking));
  if (asks.length) add(15, 'Language', 'Asks for credentials, OTP or payment details', `Mentions: ${asks.join(', ')}`);

  // ---- attachments
  const attachments = [];
  for (const m of String(raw).matchAll(/filename\*?=\s*"?([^";\n]+)"?/gi)) {
    const name = m[1].trim();
    const parts = name.toLowerCase().split('.');
    const ext = parts[parts.length - 1];
    const dbl = parts.length > 2;
    const risky = RISKY_EXT.includes(ext);
    attachments.push({ name, ext, risky, double: dbl });
    if (risky) add(25, 'Attachment', `Risky attachment type .${ext}`, name);
    if (dbl && risky) add(10, 'Attachment', 'Double extension disguises the file type', name);
  }

  const score = Math.min(100, indicators.reduce((a, b) => a + b.weight, 0));
  const verdict = score >= 60 ? 'phishing' : score >= 25 ? 'suspicious' : 'likely-safe';
  const advice = verdict === 'phishing'
    ? 'Do not click or reply. Use "Report phish"; the SOC purges similar messages from all mailboxes.'
    : verdict === 'suspicious'
      ? 'Treat with caution: verify through a known channel before acting.'
      : 'No strong phishing indicators. Still never share OTPs or passwords by email.';
  return { score, verdict, advice, indicators, from, replyTo, fromCheck, subject: headers.subject || '', links, attachments, auth, parsed };
}

module.exports = { analyse, domainCheck, levenshtein, skeleton, parse, extractLinks, TRUSTED };
