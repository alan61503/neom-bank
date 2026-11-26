'use strict';
/*
 * catalog.js — operational data behind the interactive staff-portal screens
 * (topology, cloud configuration, branch & ATM devices, Neom Pay checkout,
 * compliance tracker, awareness quiz, sample messages, what-if controls,
 * guided tour). It complements data.js (framework registers). External
 * addresses use RFC 5737 ranges and internal addresses RFC 1918 ranges.
 */
const { domainToASCII } = require('node:url');

// ---------------------------------------------------------------- network topology (§3.2)
// Coordinates are for an SVG viewBox of 1200 x 700. `fw` = firewall zone id used by lib/firewall.js.
// `enforce` marks a policy enforcement point; `ids` marks a NIDS/IPS sensor (inline when ips: true).
const TOPOLOGY = {
  groups: [
    { id: 'g_aws', label: 'AWS ap-south-1 (Mumbai) — digital channels VPC + security account', x: 215, y: 20, w: 970, h: 300, cls: 'grp-cloud' },
    { id: 'g_ho', label: 'Head office, Bengaluru — VLANs 10–50', x: 215, y: 350, w: 470, h: 335, cls: 'grp-office' },
    { id: 'g_wh', label: 'Branch & ATM network — VLANs 60–99', x: 705, y: 350, w: 480, h: 335, cls: 'grp-iot' },
  ],
  nodes: [
    { id: 'internet', label: 'Internet', sub: 'customers · attackers', x: 95, y: 330, kind: 'cloud', fw: 'internet', zone: 'Untrusted' },
    { id: 'payment_gw', label: 'Card networks', sub: 'NPCI · partner APIs', x: 95, y: 120, kind: 'ext', fw: 'payment_gw', zone: 'Partner' },
    { id: 'remote', label: 'Remote staff', sub: 'ZTNA client', x: 95, y: 560, kind: 'ext', fw: null, zone: 'Remote' },
    { id: 'cloudfront', label: 'CloudFront + WAF', sub: 'edge · Shield', x: 300, y: 110, kind: 'waf', fw: 'cloudfront', zone: 'Edge', enforce: true },
    { id: 'alb', label: 'ALB', sub: 'public subnet', x: 455, y: 110, kind: 'lb', fw: 'alb', zone: 'Public subnet', enforce: true },
    { id: 'nat', label: 'NAT + Network FW', sub: 'egress allow-list', x: 455, y: 245, kind: 'fw', fw: null, zone: 'Public subnet', enforce: true },
    { id: 'app', label: 'NetBanking / API', sub: 'app subnet · NIDS mirror', x: 620, y: 80, kind: 'app', fw: 'app', zone: 'App subnet', enforce: true, ids: true },
    { id: 'admin_wms', label: 'Back-office', sub: 'branch ops · private', x: 620, y: 180, kind: 'app', fw: 'admin_wms', zone: 'App subnet', enforce: true },
    { id: 'data', label: 'RDS / Redis', sub: 'data subnet · KMS', x: 790, y: 110, kind: 'db', fw: 'data', zone: 'Data subnet', enforce: true },
    { id: 'vgw', label: 'VPN gateway', sub: 'IPsec to DC & branches', x: 620, y: 275, kind: 'vpn', fw: null, zone: 'VPC edge' },
    { id: 'siem', label: 'SIEM / GuardDuty', sub: 'security account', x: 990, y: 80, kind: 'siem', fw: 'siem', zone: 'Security account' },
    { id: 'aws_iot_core', label: 'AWS IoT Core', sub: 'alarm telemetry · mTLS', x: 990, y: 190, kind: 'iotcore', fw: 'aws_iot_core', zone: 'Managed service' },
    { id: 'ntp_dns', label: 'NTP / DNS', sub: 'approved resolvers', x: 1110, y: 280, kind: 'svc', fw: 'ntp_dns', zone: 'Shared services' },

    { id: 'ngfw_ho', label: 'NGFW (HA)', sub: 'IPS inline · URL filter', x: 330, y: 410, kind: 'fw', fw: null, zone: 'Office LAN', enforce: true, ids: true, ips: true },
    { id: 'vlan10_staff', label: 'VLAN 10 Staff', sub: '10.20.10.0/24', x: 270, y: 510, kind: 'vlan', fw: 'vlan10_staff', zone: 'Office LAN' },
    { id: 'vlan20_support', label: 'VLAN 20 Contact ctr', sub: '10.20.20.0/24', x: 395, y: 510, kind: 'vlan', fw: 'vlan20_support', zone: 'Office LAN' },
    { id: 'it_vlan30', label: 'VLAN 30 IT mgmt', sub: '10.20.30.0/27', x: 520, y: 510, kind: 'vlan', fw: 'it_vlan30', zone: 'Office LAN' },
    { id: 'vlan40_guest', label: 'VLAN 40 Guest', sub: '172.16.40.0/24', x: 270, y: 610, kind: 'vlan', fw: 'vlan40_guest', zone: 'Guest' },
    { id: 'vlan50_print', label: 'VLAN 50 Print/VoIP', sub: '10.20.50.0/24', x: 395, y: 610, kind: 'vlan', fw: 'vlan50_print', zone: 'Office LAN' },
    { id: 'net_devices', label: 'Switches / APs', sub: 'access panel · mgmt', x: 520, y: 610, kind: 'svc', fw: 'net_devices', zone: 'Management' },

    { id: 'ngfw_wh', label: 'Branch NGFW', sub: 'IPS inline · zones', x: 800, y: 410, kind: 'fw', fw: null, zone: 'Branch & ATM', enforce: true, ids: true, ips: true },
    { id: 'vlan60_wms', label: 'VLAN 60 Tellers', sub: '10.30.60.0/24', x: 760, y: 510, kind: 'vlan', fw: 'vlan60_wms', zone: 'Branch' },
    { id: 'vlan70_cctv', label: 'VLAN 70 CCTV', sub: '10.30.70.0/24', x: 880, y: 510, kind: 'iot', fw: 'vlan70_cctv', zone: 'Branch & ATM' },
    { id: 'nvr', label: 'NVR', sub: 'in-branch video', x: 1000, y: 510, kind: 'svc', fw: 'nvr', zone: 'Branch & ATM' },
    { id: 'vlan80_scanners', label: 'VLAN 80 ATMs', sub: '10.30.80.0/24 · EAP-TLS', x: 760, y: 610, kind: 'iot', fw: 'vlan80_scanners', zone: 'Branch & ATM' },
    { id: 'vlan90_locks', label: 'VLAN 90 Access', sub: '10.30.90.0/24', x: 880, y: 610, kind: 'iot', fw: 'vlan90_locks', zone: 'Branch & ATM' },
    { id: 'vlan95_sensors', label: 'VLAN 95 Alarms', sub: '10.30.95.0/24', x: 1000, y: 610, kind: 'iot', fw: 'vlan95_sensors', zone: 'Branch & ATM' },
    { id: 'vlan99_quarantine', label: 'VLAN 99 Quarantine', sub: 'isolated · no routes', x: 1115, y: 560, kind: 'quarantine', fw: 'vlan99_quarantine', zone: 'Quarantine' },
  ],
  edges: [
    ['internet', 'cloudfront'], ['cloudfront', 'alb'], ['alb', 'app'], ['app', 'data'], ['app', 'admin_wms'],
    ['app', 'nat'], ['nat', 'internet'], ['payment_gw', 'internet'], ['remote', 'internet'],
    ['admin_wms', 'vgw'], ['app', 'siem'], ['vgw', 'siem'], ['vgw', 'ngfw_ho'], ['vgw', 'ngfw_wh'],
    ['aws_iot_core', 'internet'], ['aws_iot_core', 'siem'], ['ntp_dns', 'siem'], ['vgw', 'ntp_dns'],
    ['ngfw_ho', 'internet'], ['ngfw_wh', 'internet'],
    ['ngfw_ho', 'vlan10_staff'], ['ngfw_ho', 'vlan20_support'], ['ngfw_ho', 'it_vlan30'], ['ngfw_ho', 'vlan40_guest'],
    ['ngfw_ho', 'vlan50_print'], ['ngfw_ho', 'net_devices'],
    ['ngfw_wh', 'vlan60_wms'], ['ngfw_wh', 'vlan70_cctv'], ['ngfw_wh', 'nvr'], ['ngfw_wh', 'vlan80_scanners'],
    ['ngfw_wh', 'vlan90_locks'], ['ngfw_wh', 'vlan95_sensors'], ['ngfw_wh', 'vlan99_quarantine'],
  ],
  // default source IP per zone for the packet simulator
  defaultIp: {
    internet: '203.0.113.50', payment_gw: '198.51.100.30', cloudfront: '198.51.100.20', alb: '10.0.0.10', app: '10.0.2.15',
    admin_wms: '10.0.2.40', data: '10.0.4.20', siem: '10.9.0.10', aws_iot_core: '10.0.9.5', ntp_dns: '10.9.0.53',
    vlan10_staff: '10.20.10.44', vlan20_support: '10.20.20.31', it_vlan30: '10.20.30.5', vlan40_guest: '172.16.40.23',
    vlan50_print: '10.20.50.12', net_devices: '10.20.30.20', vlan60_wms: '10.30.60.21', vlan70_cctv: '10.30.70.13',
    nvr: '10.30.70.2', vlan80_scanners: '10.30.80.17', vlan90_locks: '10.30.90.8', vlan95_sensors: '10.30.95.10',
    vlan99_quarantine: '10.30.99.13',
  },
  presets: [
    { label: 'Customer → NetBanking (TCP 443)', src: 'internet', dst: 'cloudfront', proto: 'TCP', port: 443 },
    { label: 'Internet → database (TCP 5432)', src: 'internet', dst: 'data', proto: 'TCP', port: 5432 },
    { label: 'SQLi through the WAF', src: 'internet', dst: 'cloudfront', proto: 'TCP', port: 443, payload: "/netbanking/txn?id=1' OR '1'='1" },
    { label: 'Staff laptop → web (TCP 443)', src: 'vlan10_staff', dst: 'internet', proto: 'TCP', port: 443 },
    { label: 'Branch CCTV → internet (C2)', src: 'vlan70_cctv', dst: 'internet', proto: 'TCP', port: 48101 },
    { label: 'ATM → ATM switch via IPsec', src: 'vlan80_scanners', dst: 'admin_wms', proto: 'TCP', port: 443 },
    { label: 'Guest Wi-Fi → staff VLAN', src: 'vlan40_guest', dst: 'vlan10_staff', proto: 'TCP', port: 445 },
    { label: 'Alarm gateway → AWS IoT Core', src: 'vlan95_sensors', dst: 'aws_iot_core', proto: 'TCP', port: 8883 },
  ],
};

// ---------------------------------------------------------------- cloud (Ch7) — digital-channel AWS account state
const CLOUD_BASELINE = {
  account: { id: '111122223333', alias: 'neom-digital-prod', region: 'ap-south-1',
    root_mfa: false, root_access_keys: true, password_min_length: 8, scp_region_lock: false },
  logging: { cloudtrail: false, cloudtrail_validation: false, flow_logs: false, guardduty: false, config_recorder: false },
  buckets: [
    { name: 'neom-statements-prod', public_access_block: false, acl: 'public-read', encryption: null, versioning: false, purpose: 'Customer e-statements (personal data)' },
    { name: 'neom-static-assets', public_access_block: true, acl: 'private', encryption: 'aws:kms', versioning: true, purpose: 'NetBanking images served via CloudFront OAC' },
    { name: 'neom-log-archive', public_access_block: true, acl: 'private', encryption: 'aws:kms', versioning: true, purpose: 'Write-once log archive (Object Lock)' },
  ],
  security_groups: [
    { id: 'sg-0db5432', name: 'rds-netbanking-sg', ingress: [{ port: 5432, cidr: '0.0.0.0/0' }, { port: 5432, cidr: 'sg-app' }] },
    { id: 'sg-0bastion', name: 'legacy-bastion-sg', ingress: [{ port: 22, cidr: '0.0.0.0/0' }] },
    { id: 'sg-0alb443', name: 'alb-sg', ingress: [{ port: 443, cidr: 'pl-cloudfront' }] },
  ],
  volumes: [
    { id: 'vol-0rpt01', attached: 'reports-worker-1', encrypted: false, size_gb: 100 },
    { id: 'vol-0app01', attached: 'ecs-node-1', encrypted: true, size_gb: 50 },
  ],
  iam_users: [
    { name: 'dev-ravi', mfa: false, access_key_age_days: 412, policies: ['AdministratorAccess'] },
    { name: 'ci-legacy', mfa: false, access_key_age_days: 230, policies: ['PowerUserAccess'] },
  ],
  iam_policies: [
    { name: 'reports-task-policy', statements: [{ effect: 'Allow', action: '*', resource: '*' }] },
    { name: 'web-task-policy', statements: [{ effect: 'Allow', action: 's3:GetObject', resource: 'arn:aws:s3:::neom-static-assets/*' }] },
  ],
  rds: [{ id: 'neom-netbanking-db', encrypted: true, public: false, backup_retention_days: 1, multi_az: true }],
};

// `kaveri` / owner 'kaveri' are the customer-side keys of the shared-responsibility table (kept for the view).
const SHARED_RESPONSIBILITY = [
  { layer: 'Facilities, hardware, hypervisor', aws: 'Physical security, hardware lifecycle, virtualisation isolation', kaveri: 'Choose region (Mumbai) to keep data and logs in India', owner: 'aws' },
  { layer: 'Managed services (RDS, S3, ECS Fargate)', aws: 'Patching of the underlying OS and service software', kaveri: 'Engine versions, parameters, encryption, backups, access policies', owner: 'shared' },
  { layer: 'Identity and access', aws: 'IAM service availability', kaveri: 'Users, roles, MFA, key hygiene, permission boundaries', owner: 'kaveri' },
  { layer: 'Network', aws: 'Global network and DDoS protection at the edge', kaveri: 'VPC design, subnets, security groups, NACLs, WAF rules', owner: 'shared' },
  { layer: 'Data and application', aws: '—', kaveri: 'Classification, encryption keys, application code, logging', owner: 'kaveri' },
];

// ---------------------------------------------------------------- Branch & ATM estate (Ch10) — device inventory
const IOT_DEVICES = [
  // id, name, type, vlan, ip, mac, model, location, firmware, latest, default_creds, telnet, cert?, last_seen_min_ago
  ['CAM-01', 'ATM lobby camera', 'camera', 70, '10.30.70.11', '02:4b:00:70:00:11', 'VistaCam IPC-200', 'MG Road branch · ATM lobby', '2.4.1', '2.6.0', 0, 0, 1, 1],
  ['CAM-02', 'Banking hall camera', 'camera', 70, '10.30.70.12', '02:4b:00:70:00:12', 'VistaCam IPC-200', 'MG Road branch · banking hall', '2.6.0', '2.6.0', 0, 0, 1, 2],
  ['CAM-03', 'Cash counter camera', 'camera', 70, '10.30.70.13', '02:4b:00:70:00:13', 'GenericCam HX-1', 'MG Road branch · cash counter', '1.0.7', '1.2.3', 1, 1, 0, 1],
  ['NVR-01', 'Branch video recorder', 'nvr', 70, '10.30.70.2', '02:4b:00:70:00:02', 'VistaNVR 16', 'MG Road branch · server rack', '4.1.0', '4.1.2', 0, 0, 1, 1],
  ['ATM-07', 'ATM — MG Road branch', 'atm', 80, '10.30.80.17', '02:4b:00:80:00:17', 'SelfServ 6620', 'MG Road branch · lobby', '7.2.0', '7.2.0', 0, 0, 1, 3],
  ['CRM-12', 'Cash recycler — Koramangala', 'recycler', 80, '10.30.80.22', '02:4b:00:80:00:22', 'CashCycle CR-50', 'Koramangala branch · e-lobby', '7.0.4', '7.2.0', 0, 0, 0, 2900],
  ['LCK-02', 'Strong-room door controller', 'lock', 90, '10.30.90.8', '02:4b:00:90:00:08', 'SecuraLock RF-3', 'MG Road branch · strong room', '3.3.1', '3.3.1', 0, 0, 1, 1],
  ['LCK-05', 'Vault time-lock', 'lock', 90, '10.30.90.12', '02:4b:00:90:00:12', 'SecuraLock RF-3', 'MG Road branch · vault', '3.1.0', '3.3.1', 1, 0, 1, 4],
  ['ALM-01', 'Intrusion alarm panel', 'sensor', 95, '10.30.95.21', '02:4b:00:95:00:21', 'GuardNode A2', 'MG Road branch · back office', '1.8.2', '1.8.2', 0, 0, 1, 1],
  ['TMP-04', 'Server-rack temperature sensor', 'sensor', 95, '10.30.95.24', '02:4b:00:95:00:24', 'ThermoNode T2', 'MG Road branch · server rack', '1.6.0', '1.8.2', 0, 0, 0, 1],
  ['GW-01', 'Branch IoT gateway', 'gateway', 95, '10.30.95.10', '02:4b:00:95:00:10', 'EdgeHub G1', 'MG Road branch · server rack', '5.0.3', '5.0.3', 0, 0, 1, 1],
].map(([id, name, type, vlan, ip, mac, model, location, firmware, latest, dc, telnet, cert, seenMin]) => ({
  id, name, type, vlan, ip, mac, model, location, firmware, latest_firmware: latest,
  default_creds: dc, telnet, has_cert: cert, last_seen_min: seenMin,
}));

const VLAN_FOR_TYPE = { camera: 70, nvr: 70, atm: 80, recycler: 80, lock: 90, sensor: 95, gateway: 95 };

// ---------------------------------------------------------------- Neom Pay merchant checkout (Ch19)
// Prices in paise. Purchases at merchants that accept cards through the Neom Pay gateway.
const PRODUCTS = [
  { id: 'P1', name: 'Cinema tickets ×2 — StarPlex', price: 42000, img: 'ticket' },
  { id: 'P2', name: 'Mobile recharge — 28-day pack', price: 26000, img: 'phone' },
  { id: 'P3', name: 'Metro card top-up', price: 54000, img: 'travel' },
  { id: 'P4', name: 'Electricity bill payment', price: 125000, img: 'bill' },
  { id: 'P5', name: 'Flight BLR → DEL, economy', price: 649900, img: 'travel' },
  { id: 'P6', name: 'Health insurance premium (monthly)', price: 115000, img: 'shield' },
  { id: 'P7', name: 'Laptop — electronics store', price: 1899900, img: 'device' },
];

// Neom Pay cardholders: risk-relevant attributes for the fraud engine
const CUSTOMERS = [
  { id: 'C1', name: 'Asha Menon', email: 'asha.menon@gmail.com', phone: '+91-90000-12345', city: 'Bengaluru', pincode: '560001', account_age_days: 900, contact_changed_hours: null, device_accounts: 1 },
  { id: 'C2', name: 'Vikram Rao', email: 'vikram.rao@outlook.com', phone: '+91-90000-23456', city: 'Mumbai', pincode: '400001', account_age_days: 420, contact_changed_hours: null, device_accounts: 1 },
  { id: 'C3', name: 'Neha Gupta', email: 'neha.gupta@gmail.com', phone: '+91-90000-34567', city: 'Delhi', pincode: '110001', account_age_days: 210, contact_changed_hours: null, device_accounts: 2 },
  { id: 'C4', name: 'Rohan Kulkarni (new card)', email: 'rohan.k@yahoo.co.in', phone: '+91-90000-45678', city: 'Pune', pincode: '411001', account_age_days: 0, contact_changed_hours: null, device_accounts: 1 },
  { id: 'C5', name: 'Guest payer (high risk)', email: 'deals4u@freemail.example', phone: '+91-90000-56789', city: 'Kolkata', pincode: '700001', account_age_days: 0, contact_changed_hours: 3, device_accounts: 5 },
];

const NETWORKS = {
  home_in: { label: 'Home broadband (India)', ip: '192.0.2.10', country: 'IN' },
  mobile_in: { label: 'Mobile data (India)', ip: '192.0.2.77', country: 'IN' },
  vpn_foreign: { label: 'Anonymous VPN exit (Netherlands)', ip: '203.0.113.77', country: 'NL' },
};

// card-network test numbers (Luhn-valid test PANs, not issued cards)
const TEST_CARDS = [
  { label: 'Visa test card', number: '4111 1111 1111 1111' },
  { label: 'Mastercard test card', number: '5555 5555 5555 4444' },
  { label: 'RuPay test card', number: '6521 0000 0000 0007' },
  { label: 'Invalid number (fails Luhn)', number: '4111 1111 1111 1112' },
];

// ---------------------------------------------------------------- compliance tracker (Ch26) — alignment targets, not certifications
const COMPLIANCE_ITEMS = [
  ['DPDP Act 2023', 's. 5', 'Notice to the Data Principal: itemised data and purposes, how to withdraw consent and complain to the Board', 'Compliant', 'Layered privacy notice v1.1 published in NetBanking and branches', '/staff/privacy/notice', 'DPO'],
  ['DPDP Act 2023', 's. 6', 'Consent: free, specific, informed, unconditional, unambiguous, by clear affirmative action; withdrawal as easy as giving it', 'Compliant', 'Purpose-wise unticked toggles; consent ledger records every grant / withdrawal', '/staff/privacy', 'DPO'],
  ['DPDP Act 2023', 's. 8(5)', 'Reasonable security safeguards to prevent personal-data breach', 'Partial', 'MFA, encryption, segmentation live; EDR rollout 60% complete', '/staff/cloud', 'CISO'],
  ['DPDP Act 2023', 's. 8(6)', 'Intimate the Data Protection Board and each affected Data Principal of a personal-data breach', 'Compliant', 'Breach procedure with live deadline tracking and templates', '/staff/breach', 'DPO'],
  ['DPDP Act 2023', 's. 8(7)', 'Erase personal data when the purpose is no longer served (unless retention is required by law)', 'Partial', 'Automated retention job for 6 of 8 record classes; RBI/PMLA records archived', '/staff/privacy/retention', 'DPO'],
  ['DPDP Act 2023', 's. 8(9)–(10)', 'Publish business contact of the DPO; effective grievance redressal', 'Compliant', 'DPO and Principal Nodal Officer named on the notice; complaint SLA timers', '/staff/privacy/notice', 'Principal Nodal Officer'],
  ['DPDP Act 2023', 's. 9', "Children's data: verifiable parental consent; no tracking or targeted ads at children", 'Gap', 'Minor accounts identified; exclusion from marketing segments not yet automated', '', 'DPO'],
  ['DPDP Act 2023', 'ss. 11–14', 'Rights of the Data Principal: access, correction, erasure, grievance, nomination', 'Compliant', 'DSAR workflow with full state history', '/staff/privacy', 'DPO'],
  ['DPDP Act 2023', 's. 16', 'Cross-border transfer only to non-restricted countries', 'Compliant', 'Primary data and logs in ap-south-1 / ap-south-2 and Indian data centres', '/staff/cloud', 'Cloud platform lead'],
  ['DPDP Rules 2025', 'Rule 3', 'Notice in clear and plain language, standalone and itemised', 'Compliant', 'Notice v1.1 reviewed by legal', '/staff/privacy/notice', 'DPO'],
  ['DPDP Rules 2025', 'Rule 6', 'Security safeguards incl. encryption/masking, access control, logs retained for at least one year', 'Partial', 'Logs kept 1 year; masking for operations staff pending', '/staff/privacy/pii', 'CISO'],
  ['DPDP Rules 2025', 'Rule 7', 'Breach intimation to the Board without delay and a detailed report within 72 hours', 'Compliant', 'Countdown + report template in breach notification', '/staff/breach', 'DPO'],
  ['DPDP Rules 2025', 'Rule 8', 'Erasure after the prescribed period of inactivity, with at least 48 hours prior notice', 'Partial', 'Inactive-profile purge runs; 48-hour notice template drafted', '/staff/privacy/retention', 'DPO'],
  ['DPDP Rules 2025', 'Rule 10', 'Verifiable consent of a parent before processing a child’s data', 'Gap', 'Guardian-consent flow for minor digital accounts planned for Phase 2', '', 'DPO'],
  ['RBI Cyber Security Framework', 'Annex 1', 'Board-approved cyber security policy and cyber crisis management plan', 'Partial', 'Policy approved; crisis plan tabletop pending', '/staff/roadmap', 'CISO'],
  ['RBI Cyber Security Framework', 'Annex 2', 'Report unusual cyber security incidents to the RBI within the prescribed time', 'Compliant', 'Incident clocks include the regulator report', '/staff/breach', 'CISO'],
  ['RBI Master Direction (Digital Payment Security Controls)', 'Ch. III', 'Multi-factor authentication and transaction limits for digital payments; device binding for mobile banking', 'Partial', 'Step-up OTP live; device binding rolling out', '/staff/shop', 'Head of Digital Banking'],
  ['RBI Master Direction (IT Outsourcing)', 'Para 13', 'Due diligence and audit rights over IT service providers', 'Partial', 'ATM managed-service provider reviewed; BPO review pending', '', 'Vendor risk'],
  ['CERT-In Directions 2022', 'Dir. (ii)', 'Report specified cyber incidents to CERT-In within 6 hours of noticing', 'Compliant', '6-hour countdown in breach notification', '/staff/breach', 'CISO'],
  ['CERT-In Directions 2022', 'Dir. (iv)', 'Maintain ICT system logs for 180 days within India', 'Partial', 'SIEM retention 180 days for cloud; branch NGFW logs at 90 days', '/staff/soc', 'IT infrastructure lead'],
  ['CERT-In Directions 2022', 'Dir. (i)', 'Synchronise ICT clocks to NTP servers of NIC / NPL', 'Compliant', 'Firewall rule 17 permits only approved NTP/DNS', '/staff/firewall', 'IT infrastructure lead'],
  ['CERT-In Directions 2022', 'Dir. (iii)', 'Designate a Point of Contact for CERT-In', 'Compliant', 'CISO registered as PoC', '', 'CISO'],
  ['PCI DSS v4.0', 'Req. 3', 'Do not store sensitive authentication data; render PAN unreadable (tokenisation)', 'Compliant', 'Only token + last 4 stored by Neom Pay; CVV never stored', '/staff/shop', 'Head of Cards'],
  ['PCI DSS v4.0', 'Req. 4', 'Strong cryptography for cardholder data in transit', 'Compliant', 'TLS 1.2+ only on every channel', '', 'Head of Cards'],
  ['PCI DSS v4.0', 'Req. 6.4.3', 'Inventory and authorise every script on payment pages', 'Partial', 'Strict CSP (script-src self); SRI for partner scripts pending', '/staff/shop', 'Head of Digital Banking'],
  ['PCI DSS v4.0', 'Req. 8.4', 'MFA for all access into the cardholder data environment / admin access', 'Compliant', 'TOTP MFA enforced for security and privacy roles', '/staff/security', 'CISO'],
  ['PCI DSS v4.0', 'Req. 10', 'Log and monitor all access; protect audit trails from modification', 'Compliant', 'Hash-chained tamper-evident audit log with verify', '/staff/audit', 'CISO'],
  ['PCI DSS v4.0', 'Req. 11.6.1', 'Detect unauthorised changes to payment-page headers and content', 'Gap', 'Change-detection monitor planned for Phase 2', '', 'Head of Digital Banking'],
  ['ISO/IEC 27001:2022 (alignment)', 'A.5.19–5.22', 'Information security in supplier relationships', 'Partial', 'Supplier register built; security clauses in new contracts', '', 'Vendor risk'],
  ['ISO/IEC 27001:2022 (alignment)', 'A.8.16', 'Monitoring activities', 'Compliant', 'SOC monitoring with IDS rules and live alerting', '/staff/soc', 'SOC manager'],
].map(([framework, ref, requirement, status, evidence, link, owner]) => ({ framework, ref, requirement, status, evidence, link, owner }));

const COMPLIANCE_STATUSES = ['Compliant', 'Partial', 'Gap', 'N/A'];

// ---------------------------------------------------------------- consent purposes (Ch27/33)
const PURPOSES = [
  { id: 'orders', label: 'Account & banking services', basis: 'Contract / legal obligation (KYC)', required: true },
  { id: 'mkt_email', label: 'Offers by email', basis: 'Separate opt-in consent', required: false },
  { id: 'mkt_sms', label: 'Offers by SMS', basis: 'Separate opt-in consent', required: false },
  { id: 'mkt_whatsapp', label: 'Offers on WhatsApp', basis: 'Separate opt-in consent', required: false },
  { id: 'recs', label: 'Cross-sell of insurance & investments', basis: 'Separate opt-in consent', required: false },
];

// ---------------------------------------------------------------- retention policies used by the purge job
const RETENTION_POLICIES = {
  closed_account: { label: 'Closed account (non-statutory profile data)', days: 30, from: 'closed_at', action: 'delete' },
  inactive_account: { label: 'Inactive digital profile (no login)', days: 1095, from: 'last_activity_at', action: 'delete' },
  support_ticket: { label: 'Complaint / service request', days: 730, from: 'closed_at', action: 'anonymise' },
  security_log: { label: 'Security / access log', days: 365, from: 'created_at', action: 'delete' },
  cctv_clip: { label: 'Branch / ATM CCTV footage', days: 90, from: 'created_at', action: 'delete' },
  applicant: { label: 'Unsuccessful job applicant', days: 180, from: 'created_at', action: 'delete' },
  marketing_consent_proof: { label: 'Withdrawn marketing-consent proof', days: 365, from: 'closed_at', action: 'delete' },
  invoice: { label: 'Transaction record (PMLA, 5 years)', days: 1825, from: 'created_at', action: 'archive' },
};

// ---------------------------------------------------------------- what-if controls (roadmap §6) — effects chosen so that
// applying every control reproduces the residual-risk table (§6.2) exactly.
const CONTROLS = [
  { id: 'C1', name: 'MFA everywhere (security keys for administrators)', phase: 0, effort: 2, effects: { R1: [1, 0], R3: [1, 0], R12: [1, 0] } },
  { id: 'C2', name: 'Remove root & long-lived AWS keys; SCPs', phase: 0, effort: 1, effects: { R2: [1, 0] } },
  { id: 'C3', name: 'CSPM baseline + S3 Block Public Access', phase: 0, effort: 2, effects: { R2: [1, 1] } },
  { id: 'C4', name: 'WAF managed rules on CloudFront', phase: 0, effort: 1, effects: { R5: [1, 0], R10: [1, 0] } },
  { id: 'C6', name: 'Change branch-device default passwords; block IoT internet', phase: 0, effort: 1, effects: { R8: [1, 0] } },
  { id: 'C7', name: 'Verified, immutable CBS backups + restore test', phase: 0, effort: 2, effects: { R9: [0, 1] } },
  { id: 'C8', name: 'Branch VLAN segmentation + NGFW zone policy', phase: 1, effort: 3, effects: { R8: [0, 1], R9: [0, 1] } },
  { id: 'C9', name: 'ZTNA, PAM, EDR and automated off-boarding', phase: 1, effort: 4, effects: { R9: [1, 0], R12: [1, 0] } },
  { id: 'C10', name: 'SIEM with 24×7 SOC, NTP, log retention', phase: 1, effort: 4, effects: { R1: [0, 1], R12: [0, 1] } },
  { id: 'C11', name: 'Privacy notice, consent ledger, retention jobs', phase: 1, effort: 2, effects: { R7: [1, 1] } },
  { id: 'C12', name: 'Fraud rules, login rate limits, device binding, step-up OTP', phase: 1, effort: 3, effects: { R3: [1, 1], R4: [1, 1] } },
  { id: 'C5', name: 'DMARC p=reject, mail gateway, awareness exercises', phase: 2, effort: 2, effects: { R1: [1, 0] } },
  { id: 'C13', name: 'NIDS sensors + VAPT by empanelled auditor', phase: 2, effort: 3, effects: { R5: [0, 1] } },
  { id: 'C14', name: 'Device certificates + ATM/CCTV firmware programme', phase: 2, effort: 3, effects: { R8: [1, 0] } },
  { id: 'C15', name: 'Vendor risk reviews, DPAs, API-only minimum data', phase: 2, effort: 2, effects: { R6: [1, 1] } },
  { id: 'C16', name: 'Operations masking + bulk-export alerts', phase: 2, effort: 2, effects: { R11: [1, 1] } },
  { id: 'C18', name: 'CDN shielding, Shield and rate limits', phase: 2, effort: 2, effects: { R10: [0, 1] } },
];

// ---------------------------------------------------------------- phishing (Ch18)
const PUNY_DOMAIN = domainToASCII('neombаnk.in'); // Cyrillic "а" homograph

const PHISH_SAMPLES = {
  legit: {
    label: 'Genuine statement notification',
    raw:
`From: "Neom Bank" <alerts@neombank.in>
To: asha.menon@gmail.com
Subject: Your Neom Bank account statement for October is ready
Authentication-Results: mx.gmail.com; spf=pass smtp.mailfrom=neombank.in; dkim=pass header.d=neombank.in; dmarc=pass (p=reject) header.from=neombank.in
Content-Type: text/html

<p>Dear Asha, your statement for account XX4821 is available in NetBanking.</p>
<p>Sign in at <a href="https://neombank.in/netbanking">https://neombank.in/netbanking</a> to view it.</p>
<p>Neom Bank will never ask for your OTP, PIN or password.</p>`,
  },
  courier: {
    label: 'Fake "KYC expired" alert (look-alike domain)',
    raw:
`From: "Neom Bank KYC Team" <kyc@neornbank.in>
Reply-To: kyc.update.desk@freemail.example
To: asha.menon@gmail.com
Subject: URGENT: KYC expired - account will be blocked within 24 hours
Authentication-Results: mx.gmail.com; spf=fail smtp.mailfrom=neornbank.in; dkim=none; dmarc=fail (p=reject) header.from=neornbank.in
Content-Type: text/html

<p>Dear customer, your KYC has expired. Your account will be suspended unless you act immediately.</p>
<p>Update now: <a href="http://203.0.113.45/kyc?ref=NB">https://neombank.in/kyc-update</a></p>
<p>Verify your card details and OTP to keep your account active.</p>`,
  },
  bec: {
    label: 'CEO fraud: urgent vendor payment',
    raw:
`From: "Ramesh Iyer (CFO)" <ramesh.iyer@neombank-finance.in>
Reply-To: ramesh.cfo@freemail.example
To: payments.ops@neombank.in
Subject: Confidential - change of vendor bank details, process immediately
Authentication-Results: mx.neombank.in; spf=pass smtp.mailfrom=neombank-finance.in; dkim=none; dmarc=none header.from=neombank-finance.in
Content-Type: text/plain

Hi team, our ATM cash-logistics vendor has changed banks. Kindly update the beneficiary account and
process the pending payment of Rs 8,40,000 today itself. This is urgent and confidential - do not call,
I am in a board meeting. New account details attached.`,
  },
  homograph: {
    label: 'IT service desk password reset (punycode + HTML attachment)',
    raw:
`From: "Neom IT Service Desk" <it-servicedesk@${PUNY_DOMAIN}>
To: staff@neombank.in
Subject: Action required: your password expires today
Authentication-Results: mx.neombank.in; spf=softfail smtp.mailfrom=${PUNY_DOMAIN}; dkim=fail; dmarc=fail header.from=${PUNY_DOMAIN}
Content-Type: multipart/mixed
Content-Disposition: attachment; filename="Password_Reset_Form.pdf.html"

<p>Your mailbox password expires today. Failure to verify will lock your account.</p>
<p>Click <a href="https://bit.ly/neom-reset">here to keep your password</a> or open the attached form.</p>`,
  },
};


const DEPARTMENTS = ['Branch banking', 'Contact centre', 'Treasury', 'Retail lending', 'Technology', 'Operations'];

// ---------------------------------------------------------------- PII scanner sample (Ch27/33)
const PII_SAMPLE =
`Service request #SR-2291
Customer: Asha Menon, email asha.menon@gmail.com, mobile +91 90000 12345
"Please update my KYC. My Aadhaar is 9999 4105 7058 and PAN ABCPM1234K.
Refund the disputed charge to card 4111 1111 1111 1111 or UPI asha.menon@okaxis."
Agent note: verified via OTP. Branch IFSC NEOM0001234. Account XX4821, pincode 560001.`;

module.exports = {
  TOPOLOGY, CLOUD_BASELINE, SHARED_RESPONSIBILITY, IOT_DEVICES, VLAN_FOR_TYPE,
  PRODUCTS, CUSTOMERS, NETWORKS, TEST_CARDS, COMPLIANCE_ITEMS, COMPLIANCE_STATUSES, PURPOSES,
  RETENTION_POLICIES, CONTROLS, PHISH_SAMPLES, PUNY_DOMAIN, DEPARTMENTS, PII_SAMPLE,
};
