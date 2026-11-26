'use strict';
/*
 * redblue.js — red-team / blue-team data:
 *  - attacker (red) and defender (blue) points of view on risks R1–R12
 *  - staff directory and lure templates for the phishing awareness exercise
 */
const { PUNY_DOMAIN } = require('./catalog');

const SKILL = { Low: 1, Medium: 2, High: 3 };

// Red-team POV: how an attacker reaches the crown jewels for each risk.
const RED = {
  R1: { actor: 'Phishing & vishing crew', entry: 'Staff mailbox / customer phone', crown: 'A5 staff mail, A2 customer accounts', exploit: 5, skill: 'Low', effort: 'Hours',
    path: ['Harvest staff emails from LinkedIn and the website', 'Register look-alike neornbank.in', 'Send "password expires today" lure', 'Fake sign-in page captures credentials', 'Sign in to Microsoft 365 / back-office (no MFA)', 'Read customer records'],
    mitre: ['T1589.002 Gather Email Addresses', 'T1583.001 Acquire Domains', 'T1566.002 Spearphishing Link', 'T1078 Valid Accounts'], demo: '/staff/phish', demoLabel: 'Phishing campaign (red vs blue)' },
  R2: { actor: 'Opportunistic cloud scanner', entry: 'Public S3 bucket / open security group', crown: 'A2 customer data, A3 AWS control plane', exploit: 4, skill: 'Low', effort: 'Minutes',
    path: ['Scan for public buckets and 0.0.0.0/0 ports', 'Download e-statements from the public bucket', 'Find a long-lived key on a dev laptop / repo', 'Use the *:* IAM policy to escalate', 'Copy the RDS snapshot to an attacker account'],
    mitre: ['T1595 Active Scanning', 'T1530 Data from Cloud Storage', 'T1552.001 Credentials in Files', 'T1078.004 Cloud Accounts', 'T1537 Transfer Data to Cloud Account'], demo: '/staff/cloud', demoLabel: 'CSPM scan + drift' },
  R3: { actor: 'Account-takeover bot operator', entry: 'NetBanking login API', crown: 'Customer accounts and balances', exploit: 4, skill: 'Low', effort: 'Hours',
    path: ['Buy a leaked email/password combo list', 'Replay it against /netbanking/login through proxies', 'Take over accounts without device binding', 'Add a beneficiary and transfer funds'],
    mitre: ['T1110.004 Credential Stuffing', 'T1078 Valid Accounts'], demo: '/staff/soc', demoLabel: 'SOC: credential-stuffing scenario' },
  R4: { actor: 'SIM-swap & mule fraud ring', entry: 'Mobile operator store / Neom Pay checkout', crown: 'A4 payments, customer funds', exploit: 4, skill: 'Low', effort: 'Hours',
    path: ['Social-engineer a SIM swap for the victim number', 'Receive OTPs for NetBanking and cards', 'Move funds to mule accounts', 'Card-test stolen cards on Neom Pay', 'Cash out through ATMs'],
    mitre: ['T1451 SIM Card Swap', 'T1657 Financial Theft'], demo: '/staff/shop', demoLabel: 'Neom Pay checkout + fraud engine' },
  R5: { actor: 'Web attacker', entry: 'Transaction search and branch locator', crown: 'A2 customer data (names, emails, mobile numbers)', exploit: 3, skill: 'Medium', effort: 'Days',
    path: ['Crawl NetBanking parameters', 'Probe the locator and transaction lookup with quotes', 'UNION SELECT the customers table', 'Bypass the login form with admin\'--', 'Dump PII and sell it'],
    mitre: ['T1595.002 Vulnerability Scanning', 'T1190 Exploit Public-Facing Application', 'T1213 Data from Information Repositories'], demo: '/staff/lab/sqli', demoLabel: 'SQL injection lab (red vs blue)' },
  R6: { actor: 'Attacker via a vendor', entry: 'ATM managed-service provider VPN', crown: 'A10 customer data held by vendors, A9 ATMs', exploit: 3, skill: 'Medium', effort: 'Days',
    path: ['Phish an engineer at the ATM vendor', 'Reuse the shared vendor VPN account', 'Reach the ATM management server', 'Exfiltrate customer extracts sent to the BPO by email'],
    mitre: ['T1199 Trusted Relationship', 'T1133 External Remote Services', 'T1114 Email Collection'], demo: '/staff/compliance', demoLabel: 'Vendor obligations in compliance tracker' },
  R7: { actor: 'Complainant / regulator (not a hacker)', entry: 'Consent and retention practices', crown: 'Legal standing (DPDP penalties up to ₹250 crore)', exploit: 3, skill: 'Low', effort: 'Weeks',
    path: ['Customer receives insurance cross-sell calls they never agreed to', 'Complaint to the Data Protection Board', 'Inquiry finds bundled consent and over-retention', 'Penalty and reputational damage'],
    mitre: ['n/a (compliance risk)'], demo: '/staff/privacy', demoLabel: 'Consent manager + retention job' },
  R8: { actor: 'IoT botnet / ATM malware gang', entry: 'Branch CCTV Telnet', crown: 'A9 ATMs and cash, A8 CCTV footage', exploit: 4, skill: 'Low', effort: 'Minutes',
    path: ['Scan finds Telnet 23 on a branch camera', 'Log in with root / xc3511', 'Install bot, beacon to C2', 'Pivot across the flat branch network to ATMs (jackpotting)'],
    mitre: ['T1078.001 Default Accounts', 'T1071 Application Layer Protocol', 'T1210 Exploitation of Remote Services'], demo: '/staff/iot', demoLabel: 'Branch devices + Mirai scenario' },
  R9: { actor: 'Ransomware affiliate', entry: 'Branch PC attachment', crown: 'A6 endpoints, CBS file shares, A11 HR data', exploit: 3, skill: 'Medium', effort: 'Days',
    path: ['Malicious attachment opened on a branch PC', 'Local admin → credential dump', 'Lateral SMB across the flat branch LAN', 'Encrypt shares and backups, extort'],
    mitre: ['T1566.001 Spearphishing Attachment', 'T1003 OS Credential Dumping', 'T1021.002 SMB/Admin Shares', 'T1486 Data Encrypted for Impact'], demo: '/staff/network', demoLabel: 'Packet trace: VLAN segmentation' },
  R10: { actor: 'DDoS-for-hire', entry: 'NetBanking and mobile API origin', crown: 'A1 digital channel availability', exploit: 3, skill: 'Low', effort: 'Hours',
    path: ['Rent a booter / botnet', 'Flood the origin on salary day', 'NetBanking and UPI unavailable; complaints spike'],
    mitre: ['T1498 Network Denial of Service', 'T1499 Endpoint Denial of Service'], demo: '/staff/network', demoLabel: 'Topology: CDN / WAF edge' },
  R11: { actor: 'Malicious insider (operations staff)', entry: 'Back-office customer look-up', crown: 'A2 customer data, dormant accounts', exploit: 2, skill: 'Low', effort: 'Hours',
    path: ['Search customers with full mobile and account numbers visible', 'Bulk export to CSV', 'Upload to a personal file share', 'Sell the list or misuse dormant accounts'],
    mitre: ['T1213 Data from Information Repositories', 'T1567 Exfiltration Over Web Service'], demo: '/staff/soc', demoLabel: 'SOC: exfiltration anomaly' },
  R12: { actor: 'Former employee / vendor admin', entry: 'Shared privileged VPN credentials', crown: 'A12 card data environment', exploit: 3, skill: 'Low', effort: 'Minutes',
    path: ['Keeps a shared admin password after leaving', 'Connects from an unmanaged laptop', 'Reaches the card management system without PAM', 'Exports card data'],
    mitre: ['T1133 External Remote Services', 'T1078 Valid Accounts'], demo: '/staff/security', demoLabel: 'Staff MFA, lockout & sessions' },
};

// Blue-team POV: existing controls today, treatment decision.
const BLUE = {
  R1: { existing: 'Microsoft 365 spam filter; password-only on some internal tools', treatment: 'Mitigate' },
  R2: { existing: 'Manual console changes; no CSPM', treatment: 'Mitigate' },
  R3: { existing: 'Password + SMS OTP; basic CAPTCHA', treatment: 'Mitigate' },
  R4: { existing: 'Card-network fraud screening only', treatment: 'Mitigate + transfer (chargeback rules, cyber insurance)' },
  R5: { existing: 'Framework escaping; no WAF on new paths; no CI security tests', treatment: 'Mitigate' },
  R6: { existing: 'NDAs only; shared vendor VPN; extracts by email', treatment: 'Mitigate + transfer (contract liability clauses)' },
  R7: { existing: 'Generic privacy policy; bundled consent', treatment: 'Mitigate' },
  R8: { existing: 'Vendor-installed devices on the branch network', treatment: 'Mitigate' },
  R9: { existing: 'Antivirus; nightly backup on the same network', treatment: 'Mitigate' },
  R10: { existing: 'Single region; no CDN on the mobile API', treatment: 'Mitigate + transfer (CDN / Shield SLA)' },
  R11: { existing: 'Staff see full data; no export alerts', treatment: 'Mitigate' },
  R12: { existing: 'Shared admin accounts; manual off-boarding; no PAM', treatment: 'Mitigate' },
};

function easeOfEntry(id) {
  const r = RED[id];
  return r ? r.exploit * 2 - SKILL[r.skill] : 0; // high exploitability, low skill = easiest way in
}

// ---------------------------------------------------------------- phishing awareness exercise
const EMPLOYEES = [
  ['E1', 'Priya Sharma', 'priya.sharma', 'Treasury'],
  ['E2', 'Arjun Mehta', 'arjun.mehta', 'Contact centre'],
  ['E3', 'Divya Nair', 'divya.nair', 'Contact centre'],
  ['E4', 'Kiran Rao', 'kiran.rao', 'Branch banking'],
  ['E5', 'Sneha Pillai', 'sneha.pillai', 'Retail lending'],
  ['E6', 'Rahul Verma', 'rahul.verma', 'Technology'],
  ['E7', 'Anita Joseph', 'anita.joseph', 'Operations'],
  ['E8', 'Farhan Ali', 'farhan.ali', 'Treasury'],
].map(([id, name, user, department]) => ({ id, name, email: `${user}@neombank.in`, department }));

const SENDER_DOMAINS = {
  lookalike: { domain: 'neornbank.in', label: 'Look-alike: neornbank.in ("rn" for "m")' },
  homograph: { domain: PUNY_DOMAIN, label: `Homograph punycode: ${PUNY_DOMAIN}` },
  brand: { domain: 'neombank-support.in', label: 'Brand-in-domain: neombank-support.in' },
  spoof: { domain: 'neombank.in', label: 'Exact spoof of neombank.in (fails DMARC)' },
  freemail: { domain: 'freemail.example', label: 'Free webmail account' },
};

const PHISH_TEMPLATES = {
  password: { label: 'IT: password expires today', fromName: 'Neom IT Service Desk', local: 'it-servicedesk',
    subject: 'Action required: your password expires today',
    body: 'Your Neom Bank mailbox password expires today. Failure to verify will lock your account within 24 hours.\nClick below to keep your current password.',
    linkText: 'https://sso.neombank.in/keep-password' },
  invoice: { label: 'Finance: overdue vendor invoice', fromName: 'Accounts Payable - Neom Bank', local: 'accounts.payable',
    subject: 'URGENT: overdue invoice INV-4471 - vendor payment blocked',
    body: 'Invoice INV-4471 from our ATM cash-logistics vendor is overdue and the service will be suspended. Please review and approve immediately.\nSign in to view the invoice.',
    linkText: 'https://neombank.in/vendor-portal/INV-4471' },
  parcel: { label: 'HR: salary revision letter', fromName: 'Neom Bank HR', local: 'hr.payroll',
    subject: 'Your salary revision letter - verify within 24 hours',
    body: 'Your revised compensation letter is ready. Verify your account details immediately to view it before it expires.',
    linkText: 'https://hr.neombank.in/letters' },
  ceo: { label: 'CEO fraud: confidential request', fromName: 'Meera Iyengar (MD & CEO)', local: 'md.office',
    subject: 'Confidential - need your help today',
    body: 'I am in a board meeting and cannot talk. This is urgent and confidential: sign in to the shared document and confirm the vendor payment today itself.',
    linkText: 'https://sharepoint.neombank.in/board-doc' },
};

// genuine internal mails so the mailbox has normal traffic
const INBOX_SEED = [
  { from_name: 'HR Team', from_addr: 'hr@neombank.in', subject: 'Holiday calendar for December', body: 'Branch holiday dates are on the intranet. Weekend ATM replenishment rosters are posted separately.' },
  { from_name: 'Information Security', from_addr: 'infosec@neombank.in', subject: 'Reminder: use the Report-phish button', body: 'If something looks off, press "Report phish". Reporting is never penalised. We will never ask for your password or OTP by email.' },
  { from_name: 'Branch Operations', from_addr: 'branch.ops@neombank.in', subject: 'Daily branch summary', body: 'Yesterday: 18,420 teller transactions, 96.8% ATM uptime, 3 cash-recycler faults resolved.' },
];

module.exports = { RED, BLUE, SKILL, easeOfEntry, EMPLOYEES, SENDER_DOMAINS, PHISH_TEMPLATES, INBOX_SEED };
