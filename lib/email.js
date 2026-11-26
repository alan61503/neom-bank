'use strict';
/*
 * email.js — genuinely-working SPF / DKIM / DMARC parser.
 * Accepts either a block of DNS TXT records (SPF / DKIM / DMARC / MTA-STS) or an
 * email "Authentication-Results:" header, and reports the SPF result, DKIM
 * presence and the DMARC policy (none / quarantine / reject) with pass/fail
 * reasoning. Purely string parsing of pasted records — no live DNS lookups.
 */

function extractQuoted(line) {
  // Join the quoted segments of a TXT record (handles multi-string records).
  const quoted = line.match(/"([^"]*)"/g);
  if (quoted) return quoted.map((q) => q.slice(1, -1)).join('');
  return line;
}

function parseSpf(text) {
  // Find an SPF record (v=spf1 ...).
  const m = text.match(/v=spf1[^"\n]*/i);
  if (!m) return { present: false, reason: 'No SPF record (v=spf1) found.' };
  const record = m[0].trim();
  const includes = [...record.matchAll(/include:([^\s"]+)/gi)].map((x) => x[1]);
  const allMatch = record.match(/([~\-+?])all/i);
  const qualifier = allMatch ? allMatch[1] : null;
  const policyMap = { '-': 'fail (hardfail)', '~': 'softfail', '+': 'pass (allow all — insecure)', '?': 'neutral' };
  return {
    present: true,
    record,
    includes,
    qualifier,
    allPolicy: qualifier ? policyMap[qualifier] : 'unspecified (no "all" mechanism)',
    strong: qualifier === '-',
    reason: qualifier === '-'
      ? 'Ends in -all: unauthorised senders are a hard fail (recommended).'
      : qualifier === '~'
        ? 'Ends in ~all (softfail): unauthorised senders are marked, not rejected. Tighten to -all.'
        : qualifier
          ? `Ends in ${qualifier}all: weak policy for unauthorised senders.`
          : 'No "all" mechanism — SPF cannot make a definitive decision.',
  };
}

function parseDkim(text) {
  // DKIM TXT records contain v=DKIM1 and a p= public key. A selector sits in the name.
  const present = /v=DKIM1/i.test(text);
  if (!present) {
    // An Authentication-Results header may report dkim=... instead.
    const ar = text.match(/dkim=(\w+)/i);
    if (ar) {
      return { present: ar[1].toLowerCase() !== 'none', result: ar[1].toLowerCase(),
        reason: `Authentication-Results reports dkim=${ar[1].toLowerCase()}.` };
    }
    return { present: false, reason: 'No DKIM record (v=DKIM1) or dkim= result found.' };
  }
  const selMatch = text.match(/([A-Za-z0-9_-]+)\._domainkey/i);
  const keyMatch = text.match(/p=([A-Za-z0-9/+=.]+)/);
  const hasKey = !!(keyMatch && keyMatch[1] && keyMatch[1].replace(/\./g, '').length > 0);
  return {
    present: true,
    selector: selMatch ? selMatch[1] : '(selector in record name)',
    hasKey,
    reason: hasKey
      ? `DKIM public key published under selector "${selMatch ? selMatch[1] : '?'}" — outbound mail can be signed.`
      : 'DKIM record present but public key (p=) is empty — selector revoked / misconfigured.',
  };
}

function parseDmarc(text) {
  // DMARC record (v=DMARC1) OR a dmarc= result in an Authentication-Results header.
  const rec = text.match(/v=DMARC1[^"\n]*/i);
  if (rec) {
    const record = rec[0].trim();
    const p = (record.match(/\bp=(\w+)/i) || [])[1] || 'none';
    const pct = (record.match(/\bpct=(\d+)/i) || [])[1] || '100';
    const rua = (record.match(/rua=([^;\s"]+)/i) || [])[1] || null;
    const adkim = (record.match(/adkim=(\w)/i) || [])[1] || 'r';
    const aspf = (record.match(/aspf=(\w)/i) || [])[1] || 'r';
    const policy = p.toLowerCase();
    const enforced = policy === 'reject' || policy === 'quarantine';
    return {
      present: true, record, policy, pct, rua, adkim, aspf, enforced,
      reason: policy === 'reject'
        ? 'p=reject: spoofed mail from this domain is rejected outright (strongest).'
        : policy === 'quarantine'
          ? 'p=quarantine: spoofed mail is sent to spam/quarantine (intermediate).'
          : 'p=none: monitoring only — reports are collected but nothing is blocked yet.',
    };
  }
  // Authentication-Results path
  const ar = text.match(/dmarc=(\w+)/i);
  if (ar) {
    const result = ar[1].toLowerCase();
    const polMatch = text.match(/p=(\w+)/i);
    return {
      present: true, fromHeader: true, result, policy: polMatch ? polMatch[1].toLowerCase() : null,
      enforced: result === 'fail',
      reason: result === 'pass'
        ? 'Authentication-Results reports dmarc=pass — aligned SPF or DKIM.'
        : `Authentication-Results reports dmarc=${result}` +
          (polMatch ? ` with p=${polMatch[1].toLowerCase()} — message would be ${polMatch[1].toLowerCase() === 'reject' ? 'rejected' : 'quarantined'}.` : '.'),
    };
  }
  return { present: false, reason: 'No DMARC record (v=DMARC1) or dmarc= result found.' };
}

function parseMtaSts(text) {
  const present = /v=STSv1/i.test(text);
  return { present, reason: present ? 'MTA-STS published — inbound mail requires TLS.' : null };
}

/**
 * Full analysis of a DNS block or an email header.
 * @param {string} text
 */
function analyse(text) {
  const input = String(text || '');
  const spf = parseSpf(input);
  const dkim = parseDkim(input);
  const dmarc = parseDmarc(input);
  const mtaSts = parseMtaSts(input);

  // Overall verdict against "can an attacker spoof this domain?"
  const spoofProtected = dmarc.present && (dmarc.enforced || dmarc.policy === 'reject' || dmarc.policy === 'quarantine');
  let verdict;
  if (dmarc.fromHeader) {
    verdict = dmarc.result === 'pass'
      ? { level: 'pass', text: 'Message passed DMARC authentication.' }
      : { level: 'blocked', text: 'Message FAILED DMARC — a spoof attempt that enforcement would block.' };
  } else if (dmarc.present && dmarc.policy === 'reject' && spf.strong) {
    verdict = { level: 'pass', text: 'Strong posture: DMARC p=reject with SPF -all. Spoofing is blocked.' };
  } else if (dmarc.present && (dmarc.policy === 'reject' || dmarc.policy === 'quarantine')) {
    verdict = { level: 'warn', text: `DMARC enforcing (p=${dmarc.policy}) but SPF/DKIM could be tighter.` };
  } else if (dmarc.present) {
    verdict = { level: 'warn', text: 'DMARC present but p=none — monitoring only, spoofing not yet blocked.' };
  } else {
    verdict = { level: 'fail', text: 'No enforcing DMARC — the domain can be spoofed.' };
  }

  return { spf, dkim, dmarc, mtaSts, spoofProtected, verdict };
}

module.exports = { analyse, parseSpf, parseDkim, parseDmarc, parseMtaSts, extractQuoted };
