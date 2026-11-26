'use strict';
/*
 * topology.js — network graph of the target architecture and the hop-by-hop
 * packet simulator (Ch12/16). The path between two zones is found with a
 * breadth-first search over the topology; the flow is judged by the real
 * firewall evaluator (static rule base + SOC dynamic rules) at the first
 * enforcement point, the WAF inspects HTTP payloads at the edge, and inline IPS
 * / passive NIDS sensors on the path run the IDS signatures.
 */
const { TOPOLOGY } = require('./catalog');
const fw = require('./firewall');
const ids = require('./ids');

const NODE = Object.fromEntries(TOPOLOGY.nodes.map((n) => [n.id, n]));
const ADJ = {};
// egress-only links (NAT): traffic may leave the VPC this way but never enter it
const ONE_WAY = new Set(['app|nat', 'nat|internet']);
for (const [a, b] of TOPOLOGY.edges) {
  (ADJ[a] = ADJ[a] || []).push(b);
  if (!ONE_WAY.has(`${a}|${b}`)) (ADJ[b] = ADJ[b] || []).push(a);
}
const FW_TO_NODE = Object.fromEntries(TOPOLOGY.nodes.filter((n) => n.fw).map((n) => [n.fw, n.id]));

/** Shortest path (BFS) between two node ids. */
function path(from, to) {
  if (!NODE[from] || !NODE[to]) return null;
  if (from === to) return [from];
  const prev = { [from]: null };
  const q = [from];
  while (q.length) {
    const cur = q.shift();
    for (const nx of ADJ[cur] || []) {
      if (nx in prev) continue;
      prev[nx] = cur;
      if (nx === to) {
        const out = [to];
        let p = cur;
        while (p) { out.unshift(p); p = prev[p]; }
        return out;
      }
      q.push(nx);
    }
  }
  return null;
}

/**
 * Simulate a packet. Returns {path, hops[], decision, rule, waf, idsAlerts, reached}.
 * @param {{src,dst,proto,port,srcIp,dstIp,payload}} flow (src/dst are firewall zone ids)
 * @param {Array} dynamic dynamic firewall rules (fw.dynamicRules(rows))
 */
function simulate(flow, dynamic = []) {
  const srcNode = FW_TO_NODE[flow.src];
  const dstNode = FW_TO_NODE[flow.dst];
  const p = path(srcNode, dstNode) || [srcNode, dstNode];
  const verdict = fw.evaluate({ src: flow.src, dst: flow.dst, proto: flow.proto, port: flow.port,
    srcIp: flow.srcIp, dstIp: flow.dstIp }, { dynamic });

  // IDS signatures against the payload (if any)
  let idsAlerts = [];
  if (flow.payload) {
    const eng = new ids.IdsEngine();
    idsAlerts = eng.process({ t: 0, kind: 'http', method: 'GET', src_ip: flow.srcIp, dst_ip: flow.dstIp,
      src_zone: flow.src, dst_zone: flow.dst, target: flow.dst, dst_port: Number(flow.port), payload: flow.payload });
  }
  // Mirai-style telnet probes / C2 port to IoT also checked by signature
  const hops = [];
  let stopped = false;
  let reached = false;
  let enforcementDone = false;
  let wafBlocked = false;
  for (let i = 0; i < p.length; i++) {
    const n = NODE[p[i]];
    const hop = { node: n.id, label: n.label, x: n.x, y: n.y, role: n.kind, events: [] };
    if (i === 0) hop.events.push({ type: 'info', text: `Packet leaves ${n.label} (${flow.srcIp || 'n/a'}) ${flow.proto} → port ${flow.port}` });

    if (n.kind === 'waf' && flow.payload && idsAlerts.some((a) => [1000005, 1000006].includes(a.sid))) {
      hop.events.push({ type: 'deny', text: `AWS WAF managed rule blocked the request (${idsAlerts.map((a) => a.rule).join('; ')}) → HTTP 403` });
      wafBlocked = true;
      stopped = true;
    }
    if (!stopped && n.ids && i > 0) {
      if (idsAlerts.length) {
        hop.events.push({ type: n.ips ? 'deny' : 'alert', text: `${n.ips ? 'Inline IPS dropped' : 'NIDS alerted on'}: ${idsAlerts.map((a) => `SID ${a.sid} ${a.rule} [${a.mitre_id}]`).join('; ')}` });
        if (n.ips) stopped = true;
      } else {
        hop.events.push({ type: 'info', text: `${n.ips ? 'Inline IPS' : 'NIDS sensor'}: no signature matched` });
      }
    }
    if (!stopped && !enforcementDone && (n.enforce || i === p.length - 1) && i > 0) {
      enforcementDone = true;
      const r = verdict.matched;
      const ruleTxt = r ? (r.dynamic ? `dynamic rule ${r.n} (${r.note})` : `rule ${r.n}${r.isDefault ? ' (default deny)' : ''}: ${r.note}`) : 'no rule';
      hop.events.push({ type: verdict.action === 'ALLOW' ? 'allow' : 'deny', text: `${n.enforce ? `${n.label} policy` : 'Policy'} → ${verdict.action} — ${ruleTxt}` });
      if (verdict.action !== 'ALLOW') stopped = true;
    }
    if (n.kind === 'vpn' && !stopped) hop.events.push({ type: 'info', text: 'Encrypted in the IPsec site-to-site tunnel' });
    if (i === p.length - 1 && !stopped) { reached = true; hop.events.push({ type: 'allow', text: `Delivered to ${n.label}` }); }
    hops.push(hop);
    if (stopped) break;
  }
  return {
    path: p, hops, reached, decision: wafBlocked ? 'BLOCKED (WAF)' : (reached ? 'ALLOW' : 'DENY'),
    firewall: { action: verdict.action, rule: verdict.matched ? verdict.matched.n : null, note: verdict.matched ? verdict.matched.note : null, isDefault: verdict.isDefault, dynamic: !!verdict.dynamic },
    idsAlerts,
  };
}

// ================================================================ attack chains (full attack visualisation)
/*
 * An attack chain is a kill-chain across the topology: an ordered list of hops
 * (topology nodes) the attacker traverses, each annotated with the MITRE ATT&CK
 * technique applied and the asset / data put at risk. The chain maps to one of
 * the IDS replay scenarios (lib/ids), so launching it raises REAL SOC alerts.
 *
 * attackPath() computes the live outcome of a chain from real server state:
 *  - a SOC dynamic firewall rule that denies a hop's ingress flow turns that node
 *    (and everything after it) "blocked" — proving a blocked source IP stops the run;
 *  - a quarantined device turns its node "contained" and isolates the branch,
 *    stopping lateral spread.
 * The static rule base is not used to gate progression: the scenario represents an
 * intrusion that already slipped past a misconfiguration, so only the analyst's live
 * response (block IP / quarantine / segmentation) changes the picture — which is what
 * the before/after demonstration needs.
 */
const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1, none: 0 };
function worseSev(a, b) { return (SEV_RANK[b] || 0) > (SEV_RANK[a] || 0) ? b : a; }

const CHAINS = {
  web_to_core: {
    id: 'web_to_core',
    title: 'Internet web attack → customer database',
    scenario: 'sqli',
    attackerIp: '192.0.2.45',
    crownJewel: 'RDS customer database (PII, card tokens)',
    summary: 'An attacker on the internet probes NetBanking at the WAF edge, exploits the public API with SQL injection and reaches the customer database holding personal data and card tokens.',
    hops: [
      { node: 'internet', state: 'source', tactic: 'Resource Development', technique: 'Attacker host on the internet (192.0.2.45)' },
      { node: 'cloudfront', state: 'probing', mitre: { id: 'T1595', name: 'Active Scanning', tactic: 'Reconnaissance' }, technique: 'Probes NetBanking at the CloudFront / WAF edge', flow: { src: 'internet', dst: 'cloudfront', proto: 'TCP', port: 443 } },
      { node: 'alb', state: 'probing', mitre: { id: 'T1190', name: 'Exploit Public-Facing Application', tactic: 'Initial Access' }, technique: 'Request passes the load balancer to the app tier', flow: { src: 'cloudfront', dst: 'alb', proto: 'TCP', port: 443 } },
      { node: 'app', state: 'compromised', severity: 'high', mitre: { id: 'T1190', name: 'Exploit Public-Facing Application', tactic: 'Initial Access' }, technique: 'SQL injection in the NetBanking API', asset: 'NetBanking / API containers', risk: 'Application foothold on the customer query path', flow: { src: 'alb', dst: 'app', proto: 'TCP', port: 8443 } },
      { node: 'data', state: 'compromised', severity: 'critical', mitre: { id: 'T1213', name: 'Data from Information Repositories', tactic: 'Collection' }, technique: 'Reads customer rows and card tokens from RDS', asset: 'RDS / Redis — customer PII and card tokens', risk: 'Mass personal-data disclosure (DPDP breach)', flow: { src: 'app', dst: 'data', proto: 'TCP', port: 5432 } },
    ],
    remediations: [
      { action: 'block', label: 'Block 192.0.2.45 at the edge', ip: '192.0.2.45', kind: 'block_ip', reason: 'SOC block: internet web attack toward core banking' },
      { action: 'segment', label: 'Virtual-patch: deny the attacker session', ip: '192.0.2.45', kind: 'block_ip', reason: 'Micro-segmentation / WAF virtual patch isolating the data tier from the attacker session' },
    ],
  },
  mirai_branch: {
    id: 'mirai_branch',
    title: 'Mirai botnet on branch CCTV',
    scenario: 'mirai',
    attackerIp: '203.0.113.23',
    deviceId: 'CAM-03',
    deviceIp: '10.30.70.13',
    crownJewel: 'Branch CCTV estate and branch-network egress',
    summary: 'An internet host logs into branch camera CAM-03 over Telnet with vendor default credentials, enrols it into the Mirai botnet and beacons out to a command-and-control server.',
    hops: [
      { node: 'internet', state: 'source', tactic: 'Resource Development', technique: 'Mirai loader scans Telnet from 203.0.113.23' },
      { node: 'ngfw_wh', state: 'probing', mitre: { id: 'T1190', name: 'Exploit Public-Facing Application', tactic: 'Initial Access' }, technique: 'Exposed Telnet reaches the branch network', flow: { src: 'internet', dst: 'vlan70_cctv', proto: 'TCP', port: 23 } },
      { node: 'vlan70_cctv', state: 'compromised', severity: 'high', deviceHop: true, mitre: { id: 'T1078.001', name: 'Valid Accounts: Default Accounts', tactic: 'Initial Access' }, technique: 'Telnet login root / xc3511 — CAM-03 compromised', asset: 'CAM-03 branch camera (VLAN 70)', risk: 'Device enrolled in botnet; beacons to C2 198.51.100.99 and can scan the branch LAN', flow: { src: 'internet', dst: 'vlan70_cctv', proto: 'TCP', port: 23 } },
    ],
    remediations: [
      { action: 'block', label: 'Block 203.0.113.23', ip: '203.0.113.23', kind: 'block_ip', reason: 'SOC block: Mirai loader source' },
      { action: 'quarantine', label: 'Quarantine CAM-03 → VLAN 99', deviceId: 'CAM-03', kind: 'quarantine' },
    ],
  },
  lateral_ransom: {
    id: 'lateral_ransom',
    title: 'Phished endpoint → lateral move → ransomware',
    scenario: 'exfil',
    attackerIp: '10.20.20.31',
    crownJewel: 'Core banking data (RDS)',
    summary: 'A phished contact-centre PC is used to move laterally through the IT jump host into the back-office, then to stage ransomware and bulk export against core banking data.',
    hops: [
      { node: 'vlan20_support', state: 'source', severity: 'high', mitre: { id: 'T1566', name: 'Phishing', tactic: 'Initial Access' }, technique: 'Contact-centre PC ops-pc-07 compromised by phishing', asset: 'ops-pc-07 (VLAN 20)' },
      { node: 'ngfw_ho', state: 'probing', mitre: { id: 'T1021', name: 'Remote Services', tactic: 'Lateral Movement' }, technique: 'Pivots across the office NGFW', flow: { src: 'vlan20_support', dst: 'it_vlan30', proto: 'TCP', port: 443 } },
      { node: 'it_vlan30', state: 'compromised', severity: 'high', mitre: { id: 'T1078', name: 'Valid Accounts', tactic: 'Lateral Movement' }, technique: 'Steals IT admin / jump-host credentials', asset: 'IT management jump host (VLAN 30)', risk: 'Privileged pivot into managed systems', flow: { src: 'vlan20_support', dst: 'it_vlan30', proto: 'TCP', port: 443 } },
      { node: 'admin_wms', state: 'compromised', severity: 'high', mitre: { id: 'T1210', name: 'Exploitation of Remote Services', tactic: 'Lateral Movement' }, technique: 'Reaches back-office / branch operations and ATM switch link', asset: 'Staff back-office / ATM switch link', risk: 'Operational control plane exposed', flow: { src: 'it_vlan30', dst: 'admin_wms', proto: 'TCP', port: 443 } },
      { node: 'data', state: 'compromised', severity: 'critical', mitre: { id: 'T1486', name: 'Data Encrypted for Impact', tactic: 'Impact' }, technique: 'Encrypts and bulk-exports core banking data', asset: 'RDS / core banking data', risk: 'Ransomware outage and large data exfiltration (risk R11)', flow: { src: 'admin_wms', dst: 'data', proto: 'TCP', port: 5432 } },
    ],
    remediations: [
      { action: 'block', label: 'Isolate ops-pc-07 (10.20.20.31)', ip: '10.20.20.31', kind: 'block_ip', reason: 'SOC isolation of the phished endpoint' },
      { action: 'segment', label: 'Segment VLAN 20 from IT / back-office', ip: '10.20.20.31', kind: 'block_ip', reason: 'VLAN segmentation: deny the contact-centre host any lateral path' },
    ],
  },
};

/**
 * Compute the live outcome of an attack chain from real server state.
 * @param {string} chainId
 * @param {{dynamic?:Array, device?:object|null}} state  dynamic = fw.dynamicRules(rows); device = iot_devices row for the chain's device
 * @returns {object} { id, title, scenario, summary, attackerIp, deviceId, crownJewel, remediations, hops[], impact, contained, stopped, maxSeverity }
 */
function attackPath(chainId, { dynamic = [], device = null } = {}) {
  const chain = CHAINS[chainId];
  if (!chain) return null;
  let stopped = false;
  let stoppedAt = null;

  const hops = chain.hops.map((h, i) => {
    const node = NODE[h.node] || { id: h.node, label: h.node, x: 0, y: 0, kind: 'node' };
    const hop = {
      order: i, node: h.node, label: node.label, sub: node.sub || '', x: node.x, y: node.y, kind: node.kind,
      mitre: h.mitre || null, technique: h.technique || null,
      tactic: (h.mitre && h.mitre.tactic) || h.tactic || null,
      asset: h.asset || null, risk: h.risk || null, severity: h.severity || null,
      state: 'targeted', reached: false, blockedBy: null,
    };
    if (stopped) { hop.state = 'safe'; return hop; }
    if (h.state === 'source') { hop.state = 'source'; hop.reached = true; return hop; }

    // device quarantine (real iot_devices state) isolates the node and stops lateral spread
    if (h.deviceHop && device && device.status === 'quarantined') {
      hop.state = 'contained'; hop.blockedBy = `${chain.deviceId} quarantined to VLAN 99 (isolated)`;
      stopped = true; stoppedAt = hop; return hop;
    }
    // a SOC dynamic rule that denies this hop's ingress flow stops the attack here
    if (h.flow) {
      const flow = { ...h.flow, srcIp: h.flow.srcIp || chain.attackerIp };
      const v = fw.evaluate(flow, { dynamic });
      if (v.dynamic && v.action === 'DENY') {
        const isQ = v.matched && v.matched.kind === 'quarantine';
        hop.state = isQ ? 'contained' : 'blocked';
        hop.blockedBy = v.matched ? v.matched.note : 'dynamic rule';
        hop.reached = false; stopped = true; stoppedAt = hop; return hop;
      }
    }
    hop.state = h.state || 'compromised'; hop.reached = true; return hop;
  });

  const compromised = hops.filter((h) => h.state === 'compromised' || (h.state === 'source' && h.severity));
  let maxSeverity = 'none';
  for (const h of compromised) maxSeverity = worseSev(maxSeverity, h.severity || 'medium');
  const atRisk = compromised.filter((h) => h.risk).map((h) => h.risk);
  // objective reached = the final hop is compromised; contained = the run was stopped before that
  const objective = hops[hops.length - 1];
  const contained = stopped && objective.state !== 'compromised';

  return {
    id: chain.id, title: chain.title, scenario: chain.scenario, summary: chain.summary,
    attackerIp: chain.attackerIp, deviceId: chain.deviceId || null, crownJewel: chain.crownJewel,
    remediations: chain.remediations.map((r) => ({ action: r.action, label: r.label })),
    hops, stopped, contained, maxSeverity,
    impact: {
      severity: maxSeverity,
      compromisedCount: compromised.length,
      compromised: compromised.map((h) => ({ node: h.node, label: h.label, asset: h.asset, technique: h.technique, mitre: h.mitre, severity: h.severity })),
      atRisk,
      crownJewel: chain.crownJewel,
      objective: { node: objective.node, label: objective.label, reached: objective.state === 'compromised' },
      stoppedAt: stoppedAt ? { node: stoppedAt.node, label: stoppedAt.label, state: stoppedAt.state, blockedBy: stoppedAt.blockedBy } : null,
    },
  };
}

module.exports = { path, simulate, NODE, ADJ, FW_TO_NODE, CHAINS, attackPath };
