'use strict';
/*
 * data.js — single source of truth for the Neom Bank cybersecurity and privacy
 * framework: organisation profile, asset and risk registers, zones, VLANs,
 * firewall rule base, email records, privacy and legal obligations, roadmap.
 */

const ORG = {
  name: 'Neom Bank Ltd.',
  short: 'Neom Bank',
  tagline: 'Private-sector bank · headquartered in Bengaluru',
  domain: 'neombank.in',
  employees: 4200,
  branches: 180,
  atms: 420,
  customers: '3 million',
  profile:
    'Mid-size private-sector bank headquartered in Bengaluru with about 4,200 employees, 180 branches and ' +
    '420 ATMs and cash recyclers serving around 3 million retail and MSME customers. Channels: branches, ' +
    'Neom NetBanking, the Neom Mobile app, UPI, the Neom Pay card payment gateway for merchants and a 24×7 ' +
    'contact centre. The core banking system (CBS), card management system, card switch and HSMs run in the ' +
    'primary data centre in Bengaluru with a DR site in Hyderabad; the digital channels run on AWS Mumbai ' +
    '(ap-south-1). Staff email and collaboration on Microsoft 365.',
  roleCourse: 'System Security (IT845E02) — CIA-3',
};

// ---------------------------------------------------------------- assets (A1-A12)
const ASSETS = [
  ['A1', 'Digital channels: Neom NetBanking, Mobile app APIs, Neom Pay checkout', 'Application', 'Head of Digital Banking', 2, 3, 3, 'Critical'],
  ['A2', 'Customer data: KYC records, accounts, balances, transaction history', 'Data', 'Head of Technology / DPO', 3, 3, 3, 'Critical'],
  ['A3', 'AWS accounts for digital channels: IAM roles, KMS keys, network', 'Cloud control plane', 'Cloud platform lead', 3, 3, 3, 'Critical'],
  ['A4', 'Payments: card switch, Neom Pay gateway, UPI and NEFT/RTGS interfaces', 'Application / process', 'Head of Payments', 3, 3, 3, 'Critical'],
  ['A5', 'Microsoft 365 staff accounts and mail', 'SaaS', 'IT infrastructure lead', 3, 2, 2, 'High'],
  ['A6', 'Staff laptops, branch PCs and teller terminals', 'Endpoint', 'IT infrastructure lead', 2, 2, 2, 'High'],
  ['A7', 'Branch and head-office network (NGFW, switches, Wi-Fi, MPLS/SD-WAN)', 'Infrastructure', 'Network lead', 2, 3, 3, 'High'],
  ['A8', 'Branch CCTV cameras and NVR footage', 'IoT / data', 'Head of Physical Security', 3, 2, 2, 'High'],
  ['A9', 'ATMs, cash recyclers, door access and vault locks, alarm sensors', 'IoT / application', 'Head of Branch Operations', 2, 3, 3, 'High'],
  ['A10', 'Data shared with vendors (ATM managed service, card processor, contact-centre BPO)', 'Data in third-party custody', 'DPO', 3, 2, 1, 'High'],
  ['A11', 'Employee HR and payroll data', 'Data', 'Chief Human Resources Officer', 3, 2, 1, 'Medium'],
  ['A12', 'Card data environment: card management system, HSM keys, PAN vault', 'Cardholder data', 'Head of Cards', 3, 3, 2, 'High'],
].map(([id, name, type, owner, c, i, a, crit]) => ({ id, name, type, owner, c, i, a, crit }));

// ---------------------------------------------------------------- risk register (R1-R12)
function band(score) {
  return score >= 20 ? 'Critical' : score >= 10 ? 'High' : score >= 5 ? 'Medium' : 'Low';
}
const RISKS = [
  ['R1', 'Phishing and vishing against staff and customers: credential theft, fake KYC calls, OTP harvesting',
    'No DMARC enforcement; password-only access to some internal tools; awareness training once a year', 'A5, A6, A1', 5, 4,
    'MFA, DMARC reject, mail gateway, awareness exercises', 3, 3],
  ['R2', 'Cloud misconfiguration on the digital-channel AWS estate: public statement bucket, open security groups, over-privileged keys',
    'Manual console changes; long-lived access keys on developer laptops; no CSPM', 'A1, A2, A3', 4, 5,
    'CSPM, SCPs, IaC, no long-lived keys', 2, 4],
  ['R3', 'Account takeover on Neom NetBanking and the mobile app through credential stuffing',
    'No rate limiting or bot detection on the login API; device binding not enforced for new devices', 'A1, A2', 4, 4,
    'Rate limits, bot control, device binding, step-up OTP', 2, 3],
  ['R4', 'SIM-swap and OTP interception fraud, money-mule accounts and card testing on Neom Pay',
    'OTP to SMS is the only second factor; no velocity rules on new beneficiaries; weak mule-account monitoring', 'A4, A2', 4, 3,
    'Fraud rules, tokenisation, 3-D Secure, cooling period', 3, 2],
  ['R5', 'Web application attack on internet banking or Neom Pay (SQL injection, broken access control / IDOR)',
    'No WAF on pre-production paths; no security testing in CI/CD; sequential transaction references', 'A1, A2', 3, 5,
    'WAF, secure SDLC, VAPT', 2, 4],
  ['R6', 'Third-party compromise: ATM managed-service provider, card processor or contact-centre BPO',
    'Vendor VPN accounts shared between engineers; customer extracts sent by email; no vendor risk reviews', 'A2, A10', 3, 4,
    'Vendor risk reviews, DPAs, API-only minimum data', 2, 3],
  ['R7', 'Privacy violation under the DPDP Act: processing without valid consent, over-retention, cross-sell misuse of data',
    'Bundled consent for insurance cross-sell; no retention schedule enforcement; no data principal request workflow', 'A2, A10', 3, 4,
    'Consent ledger, retention jobs', 2, 3],
  ['R8', 'ATM and branch IoT compromise: ATM malware or jackpotting, CCTV botnet, door-access tampering',
    'Default passwords on cameras; ATM OS patches lag; branch IoT on the same network as teller PCs', 'A8, A9, A7', 4, 3,
    'IoT VLANs, certificates, firmware, ATM hardening', 2, 2],
  ['R9', 'Ransomware on branch or office endpoints spreading towards the core banking system',
    'Flat branch LAN; EDR on 60% of endpoints; local admin rights on teller PCs', 'A6, A7, A11', 3, 5,
    'Segmentation, EDR, immutable backups', 2, 3],
  ['R10', 'DDoS on digital channels (NetBanking, mobile API, UPI) during salary days and festive peaks',
    'Origin directly exposed; no CDN shielding or rate limits on the mobile API', 'A1', 3, 3,
    'CDN, Shield, rate limits', 2, 2],
  ['R11', 'Insider fraud: branch or operations staff misuse dormant accounts or sell customer data',
    'Staff see full account and mobile details; no alerts on bulk exports or dormant-account activity', 'A2, A11', 2, 4,
    'Masking, export alerts, maker-checker', 1, 3],
  ['R12', 'Card-data breach through unauthorised privileged or remote access (ex-staff, vendor) to the card environment',
    'Shared vendor VPN credentials; manual off-boarding; no PAM for card-system administrators', 'A6, A7, A3', 3, 4,
    'ZTNA, PAM, MFA, automated off-boarding', 1, 3],
].map(([id, scenario, vuln, assets, l, i, controls, rl, ri]) => ({
  id, scenario, vuln, assets, l, i, score: l * i, band: band(l * i),
  controls, rl, ri, rscore: rl * ri, rband: band(rl * ri),
}));

// ---------------------------------------------------------------- security zones
const ZONES = [
  ['Edge', 'CloudFront, AWS WAF, Shield', 'Untrusted input', 'OWASP managed rules, rate limits, bot control, TLS 1.2+'],
  ['Public subnet', 'ALB, NAT gateway', 'Low', 'Only port 443 from the CloudFront prefix list; egress allow-list'],
  ['App subnet', 'NetBanking web/API, mobile API, staff back-office', 'Medium', 'SG chaining, IAM task roles, image scanning, HIDS agent'],
  ['Data subnet', 'RDS, Redis, S3 endpoint', 'High', 'No internet route, KMS encryption, SG from app tier only'],
  ['Security account', 'SIEM, CloudTrail, GuardDuty, Security Hub, Backup', 'Highest', 'Separate account, write-once log bucket, restricted roles'],
  ['Head office LAN', 'VLANs 10–50, NGFW, Wi-Fi', 'Medium', '802.1X, inter-VLAN firewalling, URL filtering, IPS'],
  ['Branch & ATM network', 'VLANs 60–95, branch NGFW, IoT gateway', 'Low (devices)', 'Isolated VLANs, certificate auth, no direct internet'],
  ['Remote', 'Managed laptops, ZTNA client', 'Conditional', 'SSO + MFA, posture check, EDR, per-app access'],
].map(([zone, components, trust, controls]) => ({ zone, components, trust, controls }));

// ---------------------------------------------------------------- VLAN plan
const VLANS = [
  ['10', 'Staff', '10.20.10.0/24', 'Head-office staff laptops (wired, corporate SSID)', 'Internet (filtered), Microsoft 365, AWS admin via ZTNA'],
  ['20', 'Contact centre', '10.20.20.0/24', 'Contact-centre agent PCs', 'CRM, masked customer look-up, telephony'],
  ['30', 'IT management', '10.20.30.0/27', 'Jump hosts, IT admin PCs', 'Management of network/branch devices, AWS via IPsec'],
  ['40', 'Guest Wi-Fi', '172.16.40.0/24', 'Visitors, personal phones', 'Internet only; blocked from all RFC 1918 ranges'],
  ['50', 'Printers / VoIP', '10.20.50.0/24', 'Printers, IP phones', 'Inbound print from VLAN 10/20; VoIP to provider only'],
  ['60', 'Branch teller terminals', '10.30.60.0/24', 'Teller PCs, passbook printers', 'CBS teller application via IPsec'],
  ['70', 'CCTV', '10.30.70.0/24', 'Branch IP cameras, NVR', 'Cameras → NVR only; no internet'],
  ['80', 'ATMs & cash recyclers', '10.30.80.0/24', 'ATMs and cash recyclers (EAP-TLS)', 'ATM switch via IPsec only'],
  ['90', 'Door access / vault locks', '10.30.90.0/24', 'Door controllers, strong-room and vault locks', 'Panel ↔ locks; panel managed from VLAN 30'],
  ['95', 'Alarm & environment sensors', '10.30.95.0/24', 'Intrusion alarm, temperature sensors, IoT gateway', 'Gateway → AWS IoT Core 8883 only'],
].map(([vlan, name, subnet, devices, flows]) => ({ vlan, name, subnet, devices, flows }));

// ---------------------------------------------------------------- firewall zone catalogue (for the simulator dropdowns)
// Each zone id is a token the evaluator matches. Keep aligned with the rule table below.
const FW_ZONES = [
  { id: 'internet', label: 'Internet (untrusted)' },
  { id: 'cloudfront', label: 'CloudFront / WAF (edge)' },
  { id: 'alb', label: 'ALB (public subnet)' },
  { id: 'app', label: 'NetBanking / mobile API containers (app subnet)' },
  { id: 'data', label: 'RDS / Redis (data subnet)' },
  { id: 'it_vlan30', label: 'VLAN 30 IT management / jump hosts' },
  { id: 'admin_wms', label: 'Staff back-office & branch operations' },
  { id: 'payment_gw', label: 'Card networks / NPCI / partner APIs' },
  { id: 'vlan10_staff', label: 'VLAN 10 Staff' },
  { id: 'vlan20_support', label: 'VLAN 20 Contact centre' },
  { id: 'vlan40_guest', label: 'VLAN 40 Guest Wi-Fi' },
  { id: 'vlan50_print', label: 'VLAN 50 Printers / VoIP' },
  { id: 'vlan60_wms', label: 'VLAN 60 Branch teller terminals' },
  { id: 'vlan70_cctv', label: 'VLAN 70 Branch CCTV' },
  { id: 'vlan80_scanners', label: 'VLAN 80 ATMs & cash recyclers' },
  { id: 'vlan90_locks', label: 'VLAN 90 Door access / vault locks' },
  { id: 'vlan95_sensors', label: 'VLAN 95 Alarm sensors / IoT gateway' },
  { id: 'nvr', label: 'NVR (video recorder)' },
  { id: 'net_devices', label: 'Switches / APs / NVR / access panel' },
  { id: 'aws_iot_core', label: 'AWS IoT Core endpoint' },
  { id: 'ntp_dns', label: 'Approved NTP / DNS resolvers' },
  { id: 'siem', label: 'SIEM collectors' },
  { id: 'rfc1918', label: 'Internal RFC 1918 ranges' },
  { id: 'office_wms_vlans', label: 'Office & branch teller VLANs' },
];

// Firewall rule base — top-down, first match wins, final rule is default-deny.
// src/dst are arrays of FW_ZONES ids (or ['any']). proto: 'TCP'|'UDP'|'any'. ports: [ints] or 'any'.
const FIREWALL_RULES = [
  { n: 1, src: ['internet'], dst: ['cloudfront'], proto: 'TCP', ports: [443], action: 'ALLOW',
    srcText: 'Internet', dstText: 'CloudFront / WAF', portText: 'TCP 443',
    note: 'NetBanking, mobile API and Neom Pay; HTTP 80 only redirects to 443' },
  { n: 2, src: ['cloudfront'], dst: ['alb'], proto: 'TCP', ports: [443], action: 'ALLOW',
    srcText: 'CloudFront prefix list', dstText: 'ALB (public subnet)', portText: 'TCP 443',
    note: 'ALB reachable only via CDN, so the WAF cannot be bypassed' },
  { n: 3, src: ['alb'], dst: ['app'], proto: 'TCP', ports: [8443], action: 'ALLOW',
    srcText: 'ALB security group', dstText: 'NetBanking / API containers', portText: 'TCP 8443',
    note: 'Only the load balancer reaches the app tier' },
  { n: 4, src: ['app'], dst: ['data'], proto: 'TCP', ports: [5432, 6379], action: 'ALLOW',
    srcText: 'App security group', dstText: 'RDS / Redis', portText: 'TCP 5432, 6379',
    note: 'Database reachable only from application code' },
  { n: 5, src: ['it_vlan30'], dst: ['admin_wms'], proto: 'TCP', ports: [443], action: 'ALLOW',
    srcText: 'IT VLAN 30 + ZTNA connector', dstText: 'Staff back-office', portText: 'TCP 443',
    note: 'Staff administration never exposed to the internet' },
  { n: 6, src: ['app'], dst: ['payment_gw'], proto: 'TCP', ports: [443], action: 'ALLOW',
    srcText: 'App subnet (via NAT)', dstText: 'Card networks, NPCI, partner APIs (FQDN list)', portText: 'TCP 443',
    note: 'Egress limited to known partners; blocks data exfiltration and C2' },
  { n: 7, src: ['vlan10_staff'], dst: ['internet'], proto: 'TCP', ports: [80, 443], action: 'ALLOW',
    srcText: 'VLAN 10 Staff', dstText: 'Internet', portText: 'TCP 80/443',
    note: 'Web via URL filtering, IPS and malware scanning' },
  { n: 8, src: ['vlan10_staff', 'vlan20_support'], dst: ['vlan50_print'], proto: 'TCP', ports: [9100, 631], action: 'ALLOW',
    srcText: 'VLAN 10/20', dstText: 'VLAN 50 printers', portText: 'TCP 9100, 631',
    note: 'Printing only; printers cannot initiate connections' },
  { n: 9, src: ['it_vlan30'], dst: ['net_devices', 'nvr'], proto: 'TCP', ports: [22, 443], action: 'ALLOW',
    srcText: 'VLAN 30 IT jump hosts', dstText: 'Switches, APs, NVR, access panel', portText: 'TCP 22, 443',
    note: 'Device management only from hardened jump hosts' },
  { n: 10, src: ['vlan40_guest'], dst: ['rfc1918'], proto: 'any', ports: 'any', action: 'DENY',
    srcText: 'VLAN 40 Guest', dstText: 'RFC 1918 ranges', portText: 'Any',
    note: 'Guests isolated from every internal network' },
  { n: 11, src: ['vlan40_guest'], dst: ['internet'], proto: 'any', ports: [80, 443, 53], action: 'ALLOW',
    services: [{ proto: 'TCP', ports: [80, 443, 53] }, { proto: 'UDP', ports: [53] }],
    srcText: 'VLAN 40 Guest', dstText: 'Internet', portText: 'TCP 80/443, DNS',
    note: 'Internet-only guest access in branch lobbies, rate-limited' },
  { n: 12, src: ['vlan60_wms', 'vlan80_scanners'], dst: ['admin_wms'], proto: 'TCP', ports: [443], action: 'ALLOW',
    srcText: 'VLAN 60 tellers, VLAN 80 ATMs', dstText: 'Branch operations / ATM switch (IPsec)', portText: 'TCP 443',
    note: 'Branch and ATM traffic through the encrypted tunnel only' },
  { n: 13, src: ['vlan70_cctv'], dst: ['nvr'], proto: 'TCP', ports: [554], action: 'ALLOW',
    srcText: 'VLAN 70 cameras', dstText: 'NVR', portText: 'TCP 554 (RTSP)',
    note: 'Video stays in the branch' },
  { n: 14, src: ['vlan70_cctv'], dst: ['internet'], proto: 'any', ports: 'any', action: 'DENY',
    srcText: 'VLAN 70 cameras', dstText: 'Internet', portText: 'Any',
    note: 'Blocks vendor P2P cloud and botnet C2' },
  { n: 15, src: ['vlan95_sensors'], dst: ['aws_iot_core'], proto: 'TCP', ports: [8883], action: 'ALLOW',
    srcText: 'IoT gateway (VLAN 95)', dstText: 'AWS IoT Core endpoint', portText: 'TCP 8883',
    note: 'Only sanctioned alarm/telemetry path, mutual TLS' },
  { n: 16, src: ['vlan70_cctv', 'vlan80_scanners', 'vlan90_locks', 'vlan95_sensors'], dst: ['office_wms_vlans'], proto: 'any', ports: 'any', action: 'DENY',
    srcText: 'VLANs 70–95 (ATM / IoT)', dstText: 'Office and teller VLANs', portText: 'Any',
    note: 'Prevents lateral movement from ATMs and branch devices' },
  { n: 17, src: ['any'], dst: ['ntp_dns'], proto: 'any', ports: [123, 53], action: 'ALLOW',
    services: [{ proto: 'UDP', ports: [123, 53] }, { proto: 'TCP', ports: [53] }],
    srcText: 'All internal zones', dstText: 'Approved NTP / DNS resolvers', portText: 'UDP 123; UDP/TCP 53',
    note: 'Accurate log timestamps; direct external DNS blocked' },
  { n: 18, src: ['any'], dst: ['siem'], proto: 'TCP', ports: [6514], action: 'ALLOW',
    srcText: 'All zones', dstText: 'SIEM collectors', portText: 'TCP 6514 (syslog-TLS)',
    note: 'Central logging' },
  { n: 19, src: ['internet'], dst: ['rfc1918', 'app', 'data', 'admin_wms'], proto: 'TCP', ports: [22, 3389, 23], action: 'DENY',
    srcText: 'Internet', dstText: 'Any internal address', portText: 'TCP 22, 3389, 23',
    note: 'No remote administration from the internet' },
  { n: 20, src: ['any'], dst: ['any'], proto: 'any', ports: 'any', action: 'DENY',
    srcText: 'Any', dstText: 'Any', portText: 'Any',
    note: 'Default deny; logged for investigation', isDefault: true },
];

// ---------------------------------------------------------------- email / DNS records (neombank.in)
const EMAIL_SAMPLES = {
  strong: {
    label: 'Enforced (target state): DMARC p=reject, SPF -all',
    dns:
`neombank.in.             TXT  "v=spf1 include:spf.protection.outlook.com include:_spf.alerts-mailer.neombank.in -all"
gw2026._domainkey        TXT  "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A...2048bitkey...IDAQAB"
_dmarc                   TXT  "v=DMARC1; p=reject; pct=100; adkim=s; aspf=s; rua=mailto:dmarc-reports@neombank.in"
_mta-sts                 TXT  "v=STSv1; id=2026110601"`,
  },
  weak: {
    label: 'Starting state: DMARC p=none, SPF ~all, no DKIM key',
    dns:
`neombank.in.             TXT  "v=spf1 include:spf.protection.outlook.com ~all"
_dmarc                   TXT  "v=DMARC1; p=none; rua=mailto:dmarc-reports@neombank.in"`,
  },
  spoofed: {
    label: 'Received spoof attempt (Authentication-Results header)',
    dns:
`Authentication-Results: mx.neombank.in;
   spf=fail (sender IP is 203.0.113.9) smtp.mailfrom=alerts@neombank.in;
   dkim=none;
   dmarc=fail (p=reject dis=reject) header.from=neombank.in`,
  },
};

// ---------------------------------------------------------------- digital channels & payments
const OWASP = [
  ['A01 Broken Access Control', 'Server-side authorisation on every account, statement and beneficiary request; random UUIDs, not sequential IDs; deny by default'],
  ['A02 Cryptographic Failures', 'TLS everywhere; KMS and HSM-backed keys; passwords and MPINs hashed with a memory-hard function'],
  ['A03 Injection', 'Parameterised queries/ORM, input validation, output encoding; WAF managed rule sets'],
  ['A04 Insecure Design', 'Threat modelling for fund transfer, beneficiary addition and account recovery before build'],
  ['A05 Security Misconfiguration', 'Hardened baselines as code; CSPM; security headers; debug off in production'],
  ['A06 Vulnerable and Outdated Components', 'Dependency and image scanning in CI; patch SLAs (critical within 7 days)'],
  ['A07 Identification and Authentication Failures', 'Rate limits, device binding, breached-password check, step-up OTP, session rotation on login'],
  ['A08 Software and Data Integrity Failures', 'Signed builds, protected branches, verified webhooks, SRI for third-party scripts'],
  ['A09 Security Logging and Monitoring Failures', 'Login, payment and admin events logged to the SIEM (Section 3.7)'],
  ['A10 Server-Side Request Forgery', 'URL allow-lists for outbound fetches; egress firewall; IMDSv2 only on compute'],
].map(([item, control]) => ({ item, control }));

const FRAUD_RULES = [
  ['Card testing', '> 5 failed authorisations from one device or IP in 10 minutes on Neom Pay', 'Block device for 24 h; CAPTCHA on checkout'],
  ['High-risk first transaction', 'New card or account + amount above threshold + new device', 'Hold for review; step-up authentication'],
  ['Mule pattern', 'Many inbound credits from unrelated accounts followed by immediate cash-out', 'Freeze debits; refer to fraud operations'],
  ['SIM-swap window', 'SIM change reported by the operator in the last 48 hours, then a new beneficiary or large transfer', 'Block OTP-only authorisation; call back on registered number'],
  ['New beneficiary cooling', 'Transfer above limit to a beneficiary added less than 24 hours ago', 'Apply cooling period; notify customer on all channels'],
  ['Contact change then transfer', 'Mobile or email changed and high-value debit within 24 hours', 'Step-up OTP to the old contact; hold transaction'],
].map(([rule, signal, action]) => ({ rule, signal, action }));

const ECOM_CONTROLS = [
  'Neom Pay checkout is built so merchants never handle card data: hosted fields on the gateway; the merchant receives only a token and a signed webhook, verified (HMAC, amount, order ID) before an order is marked paid.',
  'Transport security: TLS 1.2/1.3 only, forward-secret ciphers, HSTS, Secure/HttpOnly/SameSite cookies, managed certificates.',
  'Payment page integrity: Content-Security-Policy and Subresource Integrity on checkout pages to stop e-skimming.',
  'Strong customer authentication: 3-D Secure for card-not-present transactions (RBI additional factor of authentication); UPI authorised with the UPI PIN.',
  'Card data protection: PAN tokenised at capture, keys held in the HSM, CVV never stored; card environment segmented and access via PAM only.',
];

// ---------------------------------------------------------------- privacy / DPDP
const DATA_INVENTORY = [
  ['KYC: name, address, PAN, Aadhaar (masked), photo, signature', 'Account opening, regulatory KYC', 'Legal obligation (RBI KYC Directions, PMLA)', 'CKYC registry; KYC verification vendor'],
  ['Account and transaction data', 'Running accounts, payments, statements', 'Contract / s. 7 legitimate use', 'NPCI, card networks, correspondent banks'],
  ['Card data (token, last 4)', 'Card payments, disputes', 'Contract; legal obligation', 'Card processor (PCI DSS scope)'],
  ['Marketing preferences', 'Offers by email/SMS/WhatsApp', 'Separate opt-in consent', 'Marketing platform'],
  ['Contact-centre calls and chats', 'Resolve complaints and service requests', 'Consent; legal obligation', 'Contact-centre BPO'],
  ['Device, login and usage logs', 'Security, fraud prevention', 'Legitimate use / legal obligation', 'SOC provider (security only)'],
  ['Branch and ATM CCTV footage', 'Safety, fraud and theft investigation', 'Legitimate use / legal obligation', 'Police only on lawful request'],
  ['Employee records', 'HR, payroll, statutory compliance', 'Employment purposes (s. 7(i))', 'Payroll provider'],
].map(([category, purpose, basis, shared]) => ({ category, purpose, basis, shared }));

const RETENTION = [
  ['Active customer relationship', 'While the account or service is in use', '—'],
  ['KYC records and account-opening documents', '5 years after the business relationship ends (PMLA s. 12, RBI KYC Directions)', 'Archive with restricted access, then delete'],
  ['Transaction records', '5 years from the date of the transaction (PMLA)', 'Archive, then delete'],
  ['Closed account (personal data beyond legal records)', 'Deleted within 30 days of closure, except records the law requires to be kept', 'Hard delete; removed from backups as they expire'],
  ['Marketing consent records', 'Life of consent + 1 year as proof', 'Delete'],
  ['Complaints and contact-centre recordings', '2 years after closure', 'Delete or anonymise for analytics'],
  ['Security and access logs', '1 year online (180 days searchable in India, CERT-In)', 'Automatic expiry'],
  ['Branch and ATM CCTV footage', '90 days rolling unless under investigation', 'Overwritten by NVR'],
  ['Card data', 'PAN never stored in clear — token reference only; CVV never stored', 'n/a'],
  ['Backups', '35 days', 'Automatic expiry'],
  ['Unsuccessful job applicants', '6 months', 'Delete'],
].map(([record, period, disposal]) => ({ record, period, disposal }));

const DSAR_STEPS = [
  'Request received through NetBanking, the branch, the contact centre or the grievance email, and logged with a ticket ID.',
  'Identity verified through NetBanking sign-in or an OTP to the registered mobile; no extra documents collected.',
  'Request classified (access summary, correction, erasure, consent withdrawal, nomination, grievance) and routed to the privacy office.',
  'Systems searched using the data inventory (CBS, CRM, card system, marketing platform, vendors).',
  'Action completed and processors instructed to do the same; legal retention under RBI/PMLA rules explained to the customer.',
  'Response sent within 30 days as an internal target, and in any case within the period prescribed under the DPDP Rules; the customer is told they may approach the Data Protection Board if unsatisfied.',
  'Closed requests reviewed monthly for trends and missed deadlines.',
];

// DSAR workflow states
const DSAR_STATES = ['RECEIVED', 'ID_VERIFIED', 'IN_PROGRESS', 'FULFILLED', 'CLOSED'];
const DSAR_TYPES = ['Access', 'Correction', 'Erasure', 'Consent withdrawal', 'Nomination', 'Grievance'];

const BREACH_STEPS = [
  'Detect and log: SIEM alert, staff report or vendor notice opens an incident ticket; the time of awareness is recorded.',
  'Triage and contain: the incident lead confirms scope, isolates systems, rotates credentials and preserves evidence.',
  'CERT-In and RBI: report cyber incidents of the listed types to CERT-In within 6 hours of noticing them, and to the RBI within the timeline in its cyber security directions.',
  'Data Protection Board: the DPO sends an intimation without delay, followed by a detailed report (facts, cause, mitigation, persons affected, notifications made) within 72 hours of becoming aware, as set out in the DPDP Rules 2025.',
  'Affected Data Principals: notified without delay by email/SMS in plain language — what happened, what data, likely consequences, what Neom Bank is doing, what the customer should do (for example block the card, never share OTPs) and a contact point.',
  'Other parties: card networks and NPCI if payment flows are affected; vendors and processors under contract; police cyber cell for criminal acts.',
  'Review: a lessons-learned report within 14 days, with control and risk-register updates.',
];

const ROLES = [
  ['Board / Risk Management Committee', 'Board of Directors', 'Approve security and privacy policies and budget; review cyber risk quarterly; accountable as Data Fiduciary'],
  ['CISO', 'Chief Information Security Officer', 'Owns the ISMS, risk register, security architecture, SOC and incident response; CERT-In and RBI point of contact'],
  ['Data Protection Officer', 'Senior manager, compliance', 'Notices, consent, data inventory, DPDP rights requests, breach intimation to the Board, vendor DPAs, privacy reviews'],
  ['Principal Nodal Officer / Grievance Officer', 'Customer service head', 'Customer grievances under the RBI Integrated Ombudsman Scheme; named on the website'],
  ['Digital & cloud team', 'Head of Digital Banking', 'Secure configuration, IAM, patching, backups, secure SDLC, CSPM remediation'],
  ['IT infrastructure & network team', 'Head of IT Infrastructure', 'NGFW, VLANs, SD-WAN, endpoints, EDR, ATM and branch device inventory'],
  ['Security Operations Centre', 'SOC manager', '24×7 monitoring, triage and first response'],
  ['Branch operations', 'Head of Branch Operations', 'Physical security, CCTV policy, ATM custody, cash handling, reporting incidents'],
  ['HR', 'Chief Human Resources Officer', 'Background checks, confidentiality agreements, training records, joiner-mover-leaver process'],
  ['All employees', '—', 'Follow acceptable-use policy, complete awareness training, report phishing and incidents immediately'],
].map(([role, heldBy, resp]) => ({ role, heldBy, resp }));

const RACI = [
  ['Personal-data breach notification', 'I', 'R', 'A', 'C', 'I'],
  ['Data Principal request handling', '—', 'C', 'A', 'R', 'R'],
  ['Firewall / cloud change approval', '—', 'A', '—', 'R', '—'],
  ['Vendor onboarding and DPA', 'I', 'C', 'A', 'C', '—'],
  ['Quarterly access review', 'I', 'A', 'C', 'R', '—'],
  ['Risk register review', 'A', 'R', 'C', 'C', '—'],
].map(([process, board, ciso, dpo, it, grv]) => ({ process, board, ciso, dpo, it, grv }));

const DPDP_OBLIGATIONS = [
  ['DPDP Act 2023 — notice and consent (ss. 5–6)', 'Clear notice of data and purposes; free, specific, informed, unambiguous consent by affirmative action; withdrawal as easy as giving it', 'Layered notice at onboarding and in NetBanking; unticked, purpose-wise toggles; one-click withdrawal (§5.4)'],
  ['DPDP Act — legitimate uses (s. 7) and purpose limitation', 'Process only for the consented purpose or a listed legitimate use', 'KYC and account data used for banking and legal duties; cross-sell only with separate consent'],
  ['DPDP Act — fiduciary duties (s. 8)', 'Accuracy, reasonable security safeguards, erasure when purpose ends, processor contracts, published contact, grievance redressal', 'Controls in §3–4; retention schedule (§5.3); vendor DPAs (§5.6); DPO contact and grievance form on the website'],
  ['DPDP Act — breach intimation (s. 8(6)) and DPDP Rules 2025', 'Inform the Data Protection Board and each affected Data Principal of a personal-data breach; detailed report to the Board within 72 hours', 'Breach procedure and templates (§5.5)'],
  ['DPDP Act — children (s. 9)', 'Verifiable parental consent for users under 18; no tracking, behavioural monitoring or targeted ads directed at children', 'Minor accounts operated by guardians; excluded from marketing and profiling'],
  ['DPDP Act — Data Principal rights (ss. 11–14)', 'Access, correction, completion, update, erasure, grievance redressal, nomination', 'Self-service privacy centre in NetBanking plus request workflow (§5.4)'],
  ['DPDP Act — penalties (Schedule)', 'Up to ₹250 crore for failure to take reasonable security safeguards; up to ₹200 crore for breach-notification or children\'s-data failures', 'Drives the priority of security safeguards in the implementation plan'],
].map(([obligation, requirement, compliance]) => ({ obligation, requirement, compliance }));

// ---------------------------------------------------------------- roadmap
const ROADMAP = [
  { phase: 'Phase 0 · 0–30 days', items: [
    'MFA everywhere (security keys for administrators); remove root and long-lived AWS keys [R1, R2, R12]',
    'CSPM baseline, S3 Block Public Access, WAF managed rules on CloudFront [R2, R5, R10]',
    'SPF, DKIM, DMARC p=none; report-phish button [R1]',
    'Change CCTV and branch-device default passwords; block IoT internet at the NGFW [R8]',
    'Verify CBS backups and restore; confirm CERT-In and RBI points of contact [R9]',
  ] },
  { phase: 'Phase 1 · months 1–3', items: [
    'Branch VLAN segmentation and NGFW zone policy [R8, R9]',
    'ZTNA and PAM replacing shared vendor VPN; EDR on all endpoints; automated off-boarding [R9, R12]',
    'SIEM and 24×7 SOC, 180-day/1-year log retention, NTP [All]',
    'Privacy notice, unbundled consent, data inventory, grievance officer [R7]',
    'Fraud rules, login rate limits, device binding, step-up OTP; awareness exercises [R3, R4, R1]',
  ] },
  { phase: 'Phase 2 · months 3–6', items: [
    'NIDS sensors; SIEM use cases tuned; DMARC p=reject; MTA-STS [R1, R5, R8]',
    'Branch device certificates and ATM/CCTV firmware programme [R8]',
    'Vendor risk reviews, DPAs and API-only sharing; rights-request workflow; retention jobs [R6, R7, R11]',
    'Masking for operations staff; export alerts; VAPT by a CERT-In empanelled auditor [R5, R11]',
  ] },
  { phase: 'Phase 3 · months 6–12', items: [
    'ISMS aligned to ISO/IEC 27001:2022 with the 27701 privacy extension [All]',
    'DR drill (Bengaluru → Hyderabad); incident tabletop exercises',
    'Anomaly detection (UEBA); annual risk review',
  ] },
];

const NIST_CSF = [
  ['Govern', 'Roles, RBAC and the audit trail; risk method (§2.1); board reporting (§6.2)'],
  ['Identify', 'Systems, users and asset register (§1); risk register and heat map (§2)'],
  ['Protect', 'Network segmentation, firewall rule base and MFA; branch & ATM device hygiene (§3)'],
  ['Detect', 'NIDS/HIDS, SIEM use cases and triage; phishing awareness exercise (§3.7, §4.1)'],
  ['Respond', 'Triage priorities, block IP / quarantine and incident escalation (§3.7)'],
  ['Recover', 'Backups, RPO/RTO and DR testing (§3.3); lessons-learned review'],
].map(([fn, where]) => ({ fn, where }));


// ---------------------------------------------------------------- information systems and users (§1.2–1.3)
const SYSTEMS = [
  ['Neom NetBanking and Mobile app', 'Customer sign-in, accounts, transfers, beneficiaries, statements', 'AWS: CloudFront, ALB, ECS containers', 'A1', 'app'],
  ['Digital-channel database', 'Customer profiles, sessions, beneficiaries, consent records', 'AWS RDS PostgreSQL (Multi-AZ)', 'A2', 'data'],
  ['Core banking system (CBS)', 'Accounts, deposits, loans, ledger', 'Primary data centre Bengaluru, DR Hyderabad', 'A2', null],
  ['Card management system, card switch and HSM', 'Card issuing, authorisation, PIN and key management', 'Primary data centre (segmented card environment)', 'A12', null],
  ['Neom Pay payment gateway', 'Merchant checkout, tokenisation, 3-D Secure, signed webhooks', 'Card networks and NPCI interfaces', 'A4', 'payment_gw'],
  ['Branch operations and teller system', 'Teller transactions, cash management, ATM switch link', 'Data centre; branches via IPsec / SD-WAN', 'A9', 'admin_wms'],
  ['Staff back-office', 'Customer look-up, service requests, approvals (maker-checker)', 'AWS (private subnet), staff via ZTNA', 'A1', 'admin_wms'],
  ['Email and collaboration', 'Mail, calendar, Teams, OneDrive', 'Microsoft 365 (SaaS)', 'A5', null],
  ['Contact centre CRM', 'Calls, chats, complaints, service requests', 'SaaS CRM, BPO partner', 'A2', null],
  ['Branch & ATM estate', 'ATMs, cash recyclers, CCTV + NVR, door access, alarm sensors', 'Branches; alarm telemetry to AWS IoT Core', 'A8', 'vlan70_cctv'],
  ['Office and branch network', 'Wired LAN, Wi-Fi, printers, VoIP, SD-WAN', 'Head office and branches', 'A7', 'ngfw_ho'],
].map(([system, description, hosting, asset, node]) => ({ system, description, hosting, asset, node }));

const USER_GROUPS = [
  ['Customers', '~3 million', 'NetBanking, Mobile app, UPI, branches, ATMs', 'Account takeover; SIM-swap and OTP fraud'],
  ['Branch staff', '~2,600', 'Teller system, CBS (role-based), Microsoft 365', 'Phishing; insider fraud; excessive privileges'],
  ['Technology / Digital team', '~350', 'AWS accounts, CI/CD, production support', 'Highest privilege; key leakage'],
  ['Contact-centre agents', '~600 (in-house + BPO)', 'CRM, masked customer look-up, card blocking', 'Social engineering; data misuse'],
  ['Operations & treasury', '~450', 'Payments, reconciliation, treasury dealing', 'Payment fraud; impossible-travel logins'],
  ['Head-office functions', '~200', 'Microsoft 365, HR and finance SaaS', 'Phishing; business email compromise'],
  ['Vendors (ATM MSP, card processor, auditors)', 'Several firms', 'Scoped APIs or time-bound PAM accounts', 'Third-party compromise'],
].map(([group, size, access, concern]) => ({ group, size, access, concern }));

// SIEM detection use cases and triage priorities (§3.7)
const SIEM_USE_CASES = [
  ['Suspicious staff login', 'Entra ID, Microsoft 365', 'Impossible travel, MFA push fatigue, login from new country', 'Revoke sessions, force re-enrolment', 1000010],
  ['Privileged cloud change', 'CloudTrail', 'Root login, IAM policy or CloudTrail change', 'Page CISO; verify with change ticket', null],
  ['Public exposure', 'Config, Security Hub', 'Bucket made public; SG open to 0.0.0.0/0 on 22/3389/5432', 'Auto-revert; P2 incident', null],
  ['Credential stuffing', 'WAF, NetBanking logs', 'Many failed logins across accounts from one IP/ASN', 'WAF rate rule, CAPTCHA, notify customers', 1000004],
  ['Web attack success', 'WAF, ALB', 'Injection signature followed by HTTP 200 and large response', 'Block source; review code', 1000005],
  ['Bulk data export', 'Back-office and CRM audit logs', 'Export > 500 records or after-hours export', 'Suspend account; DPO review', 1000009],
  ['Branch device anomaly', 'NIDS, NGFW', 'Camera or ATM contacts a new external IP or scans internal ranges', 'Quarantine port/VLAN, reflash', 1000008],
  ['Malware / C2', 'EDR, DNS logs', 'EDR detection or beaconing to known-bad domain', 'Isolate host, reset credentials', 1000008],
  ['Card testing', 'Neom Pay gateway', 'Spike in small failed authorisations per device or BIN', 'Throttle checkout, add rules', null],
].map(([usecase, source, logic, response, sid]) => ({ usecase, source, logic, response, sid }));

const TRIAGE = [
  ['P1 Critical', 'Confirmed data exfiltration, ransomware, admin account takeover, fraudulent payments in progress', '15 minutes', '4 hours', 'critical'],
  ['P2 High', 'Public exposure finding, malware on one host, successful phishing', '1 hour', '24 hours', 'high'],
  ['P3 Medium', 'Repeated blocked attacks, policy violation', '4 hours', '3 days', 'medium'],
  ['P4 Low', 'Informational, tuning candidates', 'Next business day', '2 weeks', 'low'],
].map(([priority, examples, ack, contain, sev]) => ({ priority, examples, ack, contain, sev }));

// Privacy principles across the data lifecycle (§5.2)
const PRIVACY_PRINCIPLES = [
  ['Collect', 'Collection limitation; data minimisation', 'Collect only fields needed for KYC and the requested product; optional fields marked; no bought lists'],
  ['Collect', 'Openness; purpose specification', 'Notice shown before collection, in English or a language of the Eighth Schedule on request'],
  ['Use', 'Use limitation; privacy as the default', 'New purposes need fresh consent or a documented legitimate use; cross-sell off by default'],
  ['Use', 'Data quality', 'Customers can update contact details in NetBanking; KYC re-verified periodically'],
  ['Store', 'Security safeguards; end-to-end security', 'Encryption, access control, logging, backups (§3); masking for operations staff'],
  ['Store', 'Storage limitation (DPDP s. 8(7))', 'Retention schedule enforced by automated deletion jobs, subject to RBI/PMLA record-keeping'],
  ['Share', 'Accountability; use limitation', 'Share only with contracted processors, minimum fields, via API; no sale of personal data'],
  ['All', 'Individual participation; respect for user privacy', 'Privacy centre for access, correction, erasure, consent withdrawal and grievances'],
  ['All', 'Proactive not reactive; privacy embedded into design', 'Privacy impact check in every product change that touches personal data'],
].map(([stage, principle, rule]) => ({ stage, principle, rule }));

// Rubric criteria used by the presenter notes
const RUBRIC = {
  profile: 'Organisation profile & asset identification (2 marks)',
  risk: 'Security risk assessment (3 marks)',
  design: 'Cloud, IoT & network security design (5 marks)',
  email: 'Email & e-commerce security measures (3 marks)',
  legal: 'Legal compliance & privacy framework (4 marks)',
  recommend: 'Final report, prioritised recommendations & justification (3 marks)',
};

module.exports = {
  ORG, ASSETS, RISKS, band, ZONES, VLANS, FW_ZONES, FIREWALL_RULES, EMAIL_SAMPLES,
  OWASP, FRAUD_RULES, ECOM_CONTROLS, DATA_INVENTORY, RETENTION, DSAR_STEPS, DSAR_STATES,
  DSAR_TYPES, BREACH_STEPS, ROLES, RACI, DPDP_OBLIGATIONS, ROADMAP, NIST_CSF, RUBRIC,
  SYSTEMS, USER_GROUPS, SIEM_USE_CASES, TRIAGE, PRIVACY_PRINCIPLES,
};
