# Neom Bank — Staff Security Operations portal

Neom Bank Ltd. is a mid-size private-sector bank headquartered in Bengaluru (about 4,200 employees, 180 branches,
420 ATMs and cash recyclers, around 3 million customers). This application serves three things from one Express
server:

| Path | Component | Owner / docs |
|---|---|---|
| `/` | Public website | see `NETBANKING.md` |
| `/netbanking/*` | Customer net banking (own `nb.sid` session, scoped to `/netbanking`) | see `NETBANKING.md` |
| `/staff/*` | **Staff Security Operations portal** (this document) | this README, `DEMO_MAPPING.md` |

The staff portal is the bank's internal security, risk and privacy console. Nothing of it is served at top-level
paths: every screen, API, SSE stream and form lives under `/staff`. Staff and customer sessions are separate cookies
(`neom.sid` and `nb.sid`); signing out of one never affects the other.

Built for **System Security (IT845E02) CIA-3** — *"Design and Evaluation of a Comprehensive Cybersecurity and
Privacy Framework for an Organization"*.

## What's inside (by screen)

| Area (rubric) | Screen | What works |
|---|---|---|
| Command centre | `/staff` Dashboard | Control-posture gauge (branch & ATM device hygiene, admin/DPO MFA), live SOC alert feed (SSE), risk donut, inherent-vs-residual chart, alerts by severity, recent audit activity |
| | `/staff/attack` Red vs Blue | Landing page for the live attack demos with a live scoreboard (attacks attempted / blocked / succeeded) |
| Org & assets (2) | `/staff/org` | Bank profile, systems (CBS, card switch, HSM, NetBanking…), user groups, A1–A12 asset register with C/I/A; click an asset → its systems, risks, zones |
| Risk assessment (3) | `/staff/risks` | **Blue team** view (asset value, L×I, existing controls, gaps, treatment, owner, residual) with clickable 5×5 heat map and admin live re-scoring; **Red team** view (easiest-way-in ranking, kill chains, MITRE ATT&CK, effort/skill, link to the live demo); **Compare** per risk |
| Cloud, IoT & network (5) | `/staff/network` | Clickable SVG topology (internet → WAF/CDN → ALB → NetBanking/API → data; head-office VLANs; branch & ATM VLANs; quarantine VLAN 99; SIEM; IoT Core); packet trace hop by hop through WAF, NGFW, IPS |
| | `/staff/firewall` | 20-rule base (first match, default deny) + dynamic SOC rules above rule 1; evaluation trace |
| | `/staff/soc` | IDS engine: 10 signature + anomaly rules (port scan, brute force, success-after-brute-force, credential stuffing on `/netbanking/login`, SQLi, XSS, branch CCTV Telnet default creds, C2 beaconing, exfiltration z-score, impossible travel); 9 scenarios; live alerts with ATT&CK; block IP, quarantine branch device, revoke sessions, acknowledge, declare (escalate) incident |
| | `/staff/activity` | Live window onto the backend: HTTP access log (method, path, status, source IP, WAF/IDS verdict) and DB-write feed (table, operation, row id, redacted columns) over SSE; the same lines print on the server's stdout |
| Email & e-commerce (3) | `/staff/phish` → `/staff/phish/mailbox` → `/staff/phish/campaign/:id` | **Phishing, red vs blue** (security awareness exercise): compose a lure (templates; look-alike `neornbank.in`, punycode homograph, brand-in-domain `neombank-support.in`, exact spoof), deliver to the staff mailbox, look-alike sign-in page that **never stores what is typed**, red-flag page, Report-phish → SOC → purge; controls ON/OFF (DMARC reject, gateway quarantine, banners, time-of-click URL protection); funnel |
| | `/staff/lab/sqli` + `/staff/store` | **SQL injection, red vs blue** on a pre-release NetBanking build (branch & ATM locator, transaction status lookup, login form) running on the AppSec team's **isolated in-memory test range** — never the bank's tables. Tautology, UNION dump of customers, schema enumeration, error-based leak, auth bypass, stacked query; exact SQL and leaked rows; IDS alerts; block IP, WAF rule, patched (parameterised) build. Admin only |
| Portal security | `/staff/audit`, `/staff/security`, `/staff/admin/db` | Hash-chained audit log (verify / tamper / restore); users, MFA, lockouts, RBAC; DB inspector (admin) |

## Security controls of the portal itself

- **Passwords**: scrypt with random salt, constant-time compare; never stored or logged in plaintext.
- **MFA**: TOTP (RFC 6238) required for `admin` and `dpo`; QR enrolment on first sign-in; replay protection; 5 wrong codes discard the half-finished sign-in. `npm run totp -- <user>` prints the current code.
- **Login protection**: per-IP rate limit (HTTP 429), per-account lockout after 5 failures for 5 minutes (HTTP 423), admin unlock.
- **Sessions**: staff cookie `neom.sid` (`HttpOnly; Secure on HTTPS; SameSite=Strict`), regenerated at password step and at sign-in, 15-minute idle timeout (`KAVERI_IDLE_MINUTES`). Customer net banking uses its own `nb.sid` cookie scoped to `/netbanking`.
- **CSRF**: synchroniser token on every state-changing POST; JSON APIs require the `X-CSRF-Token` header.
- **Headers**: helmet with strict CSP (no inline script or style), nosniff, no `X-Powered-By`, same-origin referrer.
- **Validation**: every input validated server-side (`lib/security.js`).
- **SQL**: parameterised everywhere. The only concatenated SQL is the pre-release build in the SQLi test range, which runs on a separate in-memory database; tests prove it cannot reach the portal DB.
- **RBAC**: `admin` (security_admin), `dpo` (privacy_officer), `viewer` / `analyst` (read_only), anonymous read-only. Denials return 403 and are audit-logged.
- **Audit**: SHA-256 hash chain over every entry; verify pinpoints the first altered / deleted row.

## Staff sign-in accounts

Staff sign in at **`/staff/login`**. Credentials are listed here only — never on the sign-in page.

| Username | Password | Name / role | Second factor |
|---|---|---|---|
| `admin` | `ChangeMe!Admin1` | Priya Raman — CISO (Security Admin): everything | TOTP (QR at first sign-in) |
| `dpo` | `ChangeMe!Dpo1` | Rahul Menon — Data Protection Officer: privacy, compliance, breach, retention | TOTP (QR at first sign-in) |
| `viewer` | `ChangeMe!View1` | Internal Audit — read-only | none |
| `analyst` | `ChangeMe!Analyst1` | Kiran Shetty — SOC analyst, read-only (target of `npm run demo:bruteforce`) | none |

First sign-in as `admin` shows a QR code: scan it with Google/Microsoft Authenticator or Authy. Without a phone,
run `npm run totp -- admin` while the QR page is open. Re-enrol with `npm run mfa-reset -- admin`.

## Setup & run (Windows 11, Node ≥ 22.5; tested on Node 23.5)

```powershell
cd SS_CIA3_Kaveri_Framework_Console
npm install          # express, ejs, express-session, helmet, qrcode (all pinned)
npm run certs        # self-signed certificate (uses openssl from Git for Windows if not on PATH)
npm run seed         # recreate neom.db: staff users + all operational data (+ net banking seed)
npm start            # https://127.0.0.1:9445   (http://127.0.0.1:9082 redirects to HTTPS)
```

Open **https://127.0.0.1:9445/staff** (use `127.0.0.1`, not `localhost`) and accept the self-signed certificate
warning. Without certificates the app serves plain HTTP on 9082. `node:sqlite` prints an "experimental" warning on
Node 23 — harmless. Use the in-app **DB inspector** (`/staff/admin/db`) instead of the sqlite3 CLI.

Environment variables (names kept for compatibility): `KAVERI_DB` (database path, default `neom.db`),
`KAVERI_IDLE_MINUTES` (default 15), `KAVERI_REPLAY_MS` (SOC replay speed, default 350 ms per event),
`KAVERI_SESSION_SECRET`, `KAVERI_WEBHOOK_SECRET`.

### Optional: deliver the phishing lure as a REAL email (prove the gateway decides)

The phishing exercise can send a *delivered* lure as a genuine email to **one allow-listed inbox — your own**, so
a demo proves the portal really sends mail and that the blue-team controls really decide the outcome (a message the
gateway **rejects or quarantines is never emailed**). It uses a tiny hand-written SMTP-over-implicit-TLS client
(`lib/mailer.js`, Node `node:tls` only — **no new dependency**; the five pinned packages above are unchanged). If
none of these are set, real sending is **off** and the campaign uses the in-app mailbox exactly as before (so the app
works offline and the tests need no network). For Gmail, create an **App Password** (Google Account → Security →
2-Step Verification → App passwords) and set:

| Variable | Example (Gmail) | Purpose |
|---|---|---|
| `NEOM_SMTP_HOST` | `smtp.gmail.com` | SMTP server (implicit TLS) |
| `NEOM_SMTP_PORT` | `465` | implicit-TLS port |
| `NEOM_SMTP_USER` | `you@gmail.com` | the Gmail account that authenticates |
| `NEOM_SMTP_PASS` | `abcd efgh ijkl mnop` | the 16-char Gmail **App Password** (not your login password) |
| `NEOM_SMTP_FROM` | `Neom Bank Security <you@gmail.com>` | visible From address (use your Gmail account) |
| `NEOM_PHISH_TO` | `you@gmail.com` | **the only** address the mailer will ever send to |

Guardrail: the mailer refuses any recipient other than `NEOM_PHISH_TO` and sends nothing unless every variable is
present. The look-alike sender (e.g. `neornbank.in`) stays visible as the From display name and in the body as the
teaching content; the real SMTP envelope uses your own Gmail account and the mail lands only in your own inbox. The
body carries a clear, non-deceptive footer identifying it as a Neom Bank security-awareness exercise. PowerShell:

```powershell
$env:NEOM_SMTP_HOST="smtp.gmail.com"; $env:NEOM_SMTP_PORT="465"
$env:NEOM_SMTP_USER="you@gmail.com"; $env:NEOM_SMTP_PASS="your-app-password"
$env:NEOM_SMTP_FROM="Neom Bank Security <you@gmail.com>"; $env:NEOM_PHISH_TO="you@gmail.com"
npm start
```

## Live two-terminal run — red team vs blue team (real traffic on the live server + DB)

```powershell
# Terminal 1 — the server (prints a compact [activity] line for every request + DB write)
npm run seed
npm start                 # https://127.0.0.1:9445

# Terminal 2 — drive real traffic against the running server
npm run demo:bruteforce   # staff-login brute force → real account lockout
npm run demo:sqli         # SQL injection → block-IP 403 → patched build
```

Keep the browser on **https://127.0.0.1:9445/staff/activity** (Live activity), `/staff/attack` or `/staff/soc`.

**`npm run demo:bruteforce`** sends real `POST /staff/login` requests for the `analyst` account with wrong passwords,
then the correct one. After 5 failures `users.locked_until` is set and the correct password is refused with
**HTTP 423**. *DB state changed:* `users.failed_attempts`, `users.locked_until`.

**`npm run demo:sqli`** signs in as `admin` (TOTP from the local secret, like `npm run totp`) and sends real requests
to `POST /staff/store/live`, which passes through genuine firewall-deny / IDS / WAF middleware against the isolated
test range. It (1) leaks the test-range customers table with a UNION payload on the branch locator, (2) installs a
**Block IP** deny rule so the attacker's next request gets a real **HTTP 403**, and (3) deploys the **patched
(parameterised) build** so the same payload stops leaking, then verifies the staff `users` table and the audit
chain are unchanged. *DB state changed:* `alerts` rows, a `fw_dynamic` deny rule, `settings` (`sqli.build`, `sqli.waf`).

Nothing leaves `127.0.0.1`. Finish with `npm run seed` for a fresh database.

## What is and is not connected

- Email in the phishing exercise lives in the portal's own mail store; nothing is sent over SMTP.
- No DNS, branch device or external service is contacted: the IDS, firewall and phishing-gateway engines evaluate
  stored configuration and replayed events with genuine logic.
- External addresses use RFC 5737 ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`); internal ranges are RFC 1918.
- In-memory session store and rate limiter (single process, reset on restart).
- The device "certificate" is a CA-signed JSON claim binding a device ID to a P-256 public key (not full X.509).

## Tests

```bash
npm test        # node:test — every test/*.test.js (staff portal + net banking suites)
```

| File | Covers |
|---|---|
| `crypto`, `email`, `firewall` | AES-GCM round trip + tamper, scrypt, SPF/DKIM/DMARC parser, rule evaluator incl. default deny |
| `server` | staff pages 200 with the Neom Bank brand, headers, firewall route, login, RBAC |
| `ids` | every IDS rule and scenario, thresholds, cooldown, MITRE mapping, Mirai outcome per device state |
| `engines` | phishing scoring and `neombank.in` domain checks (gateway for the awareness exercise) |
| `model` | what-if residual table, firewall groups + dynamic rules, topology and packet sim, device hygiene + CA, TOTP, SQLi test-range isolation + patched build, phishing gateway + funnel, red/blue coverage |
| `security` | CSP, no inline script/style, CSRF, session regeneration, cookie flags, lockout + unlock, rate limit, MFA, RBAC, audit chain, DB inspector, logout |
| `idle` | idle timeout ends the staff session |
| `features` | SOC → block → firewall; SSE; Mirai → quarantine; packet sim; incident escalation; risk re-score; reset |
| `live` | real-request lockout (423), Block-IP 403 on `/staff/store/live`, WAF 403, patched build, isolation, activity feed |
| `phish` | phishing OFF → inbox; look-alike page click + submit with the typed password searched for in every table (never found); report → SOC → purge; ON → DMARC reject / quarantine |
| `sqli` | SQLi leak, bypass, error-based, WAF, block, patched, isolation, admin-only |
| `staff-portal` | console not served at old top-level paths, staff login at `/staff/login`, staff logout leaves the `/netbanking` session intact |
| `bank-*` | public site and net banking (see `NETBANKING.md`) |

## Demo script (screen → report section → rubric criterion)

Before: `npm run seed`, `npm start`, then sign in at `/staff/login` as **admin** (QR / `npm run totp -- admin`).

| Screen | Do / say | Report | Rubric |
|---|---|---|---|
| `/staff/login` | Password → TOTP; lockout, rate limit, session regeneration | §4.3 | Report/presentation (3) |
| `/staff` | Control posture, KPIs, live alert feed, inherent-vs-residual risk | Intro, §1, §6.2 | Org profile (2) |
| `/staff/org` | Click A2: systems and risks | §1.1–1.4 | Org profile (2) |
| `/staff/risks` | Heat map; Blue → Red → Compare R5 | §2 | Risk assessment (3) |
| `/staff/network`, `/staff/soc`, `/staff/firewall` | Packet sim; brute force → Block IP → re-run dropped; dynamic rule B1 | §3.2–3.7 | Cloud/IoT/network (5) |
| `/staff/soc` | Mirai on branch CCTV CAM-03 → quarantine → contained | §3.4 | Cloud/IoT/network (5) |
| `/staff/attack` → `/staff/phish` | Controls OFF: lure from `neornbank.in` → mailbox → click → look-alike page → awareness page; Report phish; Controls ON: quarantined / rejected | §4.1, R1 | Email & e-commerce (3) |
| `/staff/lab/sqli` | UNION dumps customers; block IP / WAF / patched build; same payload fails | §4.2–4.3, R5 | Email & e-commerce (3) |
| `/staff/activity` | Run `npm run demo:bruteforce` and `npm run demo:sqli` from a second terminal; watch requests + DB writes stream | §3.7 | Cloud/IoT/network (5) |
| `/staff/audit`, `/staff/admin/db` | Verify → tamper → verify → restore; DB inspector | §3.7, PCI DSS 10 | Report/presentation (3) |

## Layout

```
server.js               Express app: public site + net banking registered first; staff portal = Router at /staff
routes/                 auth, core (dashboard/org/risks), network (topology/firewall/SOC), phish (awareness
                        exercise), sqli (test range), attack (red vs blue landing), admin, activity
                        site.js, netbanking.js — public site and customer net banking (see NETBANKING.md)
lib/                    data.js (framework registers), catalog.js + redblue.js (operational data), db.js (schema,
                        audit chain), demo-seed.js, security.js, totp.js, crypto.js, firewall.js, topology.js, ids.js,
                        soc.js, iot.js (branch-device state for Mirai + quarantine), email.js, phishing.js,
                        phishsim.js, risk.js, sqli.js (isolated test range), svg.js; bank/ (net banking)
views/                  EJS screens + partials
public/                 css, js, img
scripts/                seed.js, totp.js, mfa-reset.js, make-certs.js, demo-bruteforce.js, demo-sqli.js, demo-client.js
test/                   node:test suites (+ helpers.js)
```

See `DEMO_MAPPING.md` for the screen → demonstration → report → rubric table.
