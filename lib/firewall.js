'use strict';
/*
 * firewall.js — genuinely-working top-down, first-match firewall rule evaluator.
 * Walks the report's consolidated rule base (data.FIREWALL_RULES) in order and
 * returns the first rule whose source zone, destination zone, protocol and port
 * all match the supplied traffic. Unmatched traffic falls through to the default
 * deny (rule 20).
 *
 * Extensions for the interactive console:
 *  - group zones: "rfc1918" and "office_wms_vlans" in the rule table match their
 *    member zones (so Guest -> Staff VLAN hits rule 10, IoT -> Staff hits rule 16).
 *  - dynamic rules: SOC responses (block IP) and IoT quarantine are inserted ABOVE
 *    the static rule base, exactly as an analyst's emergency block would be.
 */
const { FIREWALL_RULES } = require('./data');

const INTERNAL = ['alb', 'app', 'data', 'admin_wms', 'it_vlan30', 'vlan10_staff', 'vlan20_support', 'vlan50_print',
  'vlan60_wms', 'vlan70_cctv', 'vlan80_scanners', 'vlan90_locks', 'vlan95_sensors', 'nvr', 'net_devices', 'siem',
  'ntp_dns', 'vlan99_quarantine'];
const ZONE_GROUPS = {
  rfc1918: INTERNAL,
  office_wms_vlans: ['vlan10_staff', 'vlan20_support', 'it_vlan30', 'vlan50_print', 'vlan60_wms'],
};

function zoneMatch(ruleZones, value) {
  if (ruleZones.includes('any') || ruleZones.includes(value)) return true;
  return ruleZones.some((g) => ZONE_GROUPS[g] && ZONE_GROUPS[g].includes(value));
}

function protoMatch(ruleProto, value) {
  if (ruleProto === 'any') return true;
  return ruleProto.toUpperCase() === String(value).toUpperCase();
}

function portMatch(rulePorts, value) {
  if (rulePorts === 'any') return true;
  return rulePorts.includes(Number(value));
}

/**
 * Convert DB rows from fw_dynamic into evaluator rules.
 * kind 'block_ip': deny any traffic from OR to the IP. kind 'quarantine': deny everything
 * from the device IP except management from VLAN 30 (handled by caller order).
 */
function dynamicRules(rows = []) {
  return rows.map((r, idx) => ({
    n: `${r.kind === 'quarantine' ? 'Q' : 'B'}${idx + 1}`, dynamic: true, kind: r.kind, ip: r.ip,
    src: ['any'], dst: ['any'], proto: 'any', ports: 'any', action: 'DENY',
    srcText: r.kind === 'quarantine' ? `Quarantined device ${r.ip}` : `IP ${r.ip}`,
    dstText: 'Any', portText: 'Any',
    note: r.reason || (r.kind === 'quarantine' ? 'IoT quarantine (VLAN 99)' : 'SOC emergency block'),
  }));
}

/**
 * Evaluate a traffic flow against the rule base.
 * @param {{src:string,dst:string,proto:string,port:number|string,srcIp?:string,dstIp?:string}} flow
 * @param {{dynamic?:Array}} [opts] dynamic rules from dynamicRules()
 * @returns {{action:string, matched:object, isDefault:boolean, trace:Array}}
 */
function evaluate(flow, opts = {}) {
  const { src, dst, proto, port, srcIp, dstIp } = flow;
  const trace = [];
  for (const rule of opts.dynamic || []) {
    const hit = !!rule.ip && (rule.ip === srcIp || (rule.kind === 'block_ip' && rule.ip === dstIp));
    trace.push({ n: rule.n, okSrc: hit, okDst: true, okProto: true, okPort: true, hit, dynamic: true });
    if (hit) return { action: 'DENY', matched: rule, isDefault: false, dynamic: true, trace };
  }
  for (const rule of FIREWALL_RULES) {
    const okSrc = zoneMatch(rule.src, src);
    const okDst = zoneMatch(rule.dst, dst);
    // Rules whose ports differ by protocol (e.g. "UDP 123; UDP/TCP 53") list
    // them in rule.services as [{proto, ports}]; otherwise use proto/ports.
    let okProto;
    let okPort;
    if (rule.services) {
      const anyProto = String(proto).toLowerCase() === 'any';
      const svcs = rule.services.filter((s) => anyProto || protoMatch(s.proto, proto));
      okProto = svcs.length > 0;
      okPort = svcs.some((s) => portMatch(s.ports, port));
    } else {
      okProto = protoMatch(rule.proto, proto);
      okPort = portMatch(rule.ports, port);
    }
    const hit = okSrc && okDst && okProto && okPort;
    trace.push({ n: rule.n, okSrc, okDst, okProto, okPort, hit });
    if (hit) {
      return {
        action: rule.action,
        matched: rule,
        isDefault: !!rule.isDefault,
        trace,
      };
    }
  }
  // Should never reach here because rule 20 is catch-all, but stay safe.
  return { action: 'DENY', matched: null, isDefault: true, trace };
}

module.exports = { evaluate, zoneMatch, protoMatch, portMatch, dynamicRules, ZONE_GROUPS, INTERNAL };
