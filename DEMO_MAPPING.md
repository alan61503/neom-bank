# Demo mapping — staff portal screen → what it demonstrates → report section → rubric criterion

Neom Bank staff Security Operations portal (`/staff`). The **Presenter notes** drawer (top-bar button on every screen)
carries the rubric → screen mapping. Brief chapters: Ch12 network, Ch15 IDS, Ch16 firewalls, Ch18 email/phishing,
Ch19 web/app security. The public website (`/`) and customer net banking (`/netbanking`) are described in `NETBANKING.md`.

| # | Screen (route) | Demonstrates (working, DB-backed) | Report | Chapter | Rubric |
|---|---|---|---|---|---|
| 1 | Dashboard `/staff` | Control posture (device hygiene, MFA), live SOC feed (SSE), inherent-vs-residual risk | Intro, §1, §6.2 | — | Org profile & assets (2) |
| 1b | **Red vs Blue `/staff/attack`** | Landing page for the live attack demos with a live scoreboard (attempted / blocked / succeeded) | §2, §4 | Ch15, Ch18, Ch19 | Risk (3), Email & e-commerce (3) |
| 2 | Organisation `/staff/org` | Bank profile, systems, users, A1–A12 C/I/A register linked to risks and zones | §1.1–1.4 | — | Org profile & assets (2) |
| 3 | Risk register `/staff/risks` (Blue / Red / Compare) | Heat map filter; admin re-scoring; defender view (value, L×I, gaps, treatment, owner, residual); attacker view (kill chains, ATT&CK, exploitability, skill, easiest way in) linked to live demos | §2.1–2.3 | — | Risk assessment (3) |
| 4 | Topology & packet sim `/staff/network` | Clickable zones; hop-by-hop packet through WAF/NGFW/IPS with matching rule; dynamic blocks and quarantine honoured | §3.1–3.2, §3.5 | Ch12, Ch16 | Cloud, IoT & network (5) |
| 5 | Firewall `/staff/firewall` | 20-rule base, first match, default deny, trace; SOC dynamic rules above rule 1 | §3.6 | Ch16 | Cloud, IoT & network (5) |
| 6 | SOC / IDS `/staff/soc` | 10 signature/anomaly rules, scenarios, SSE alerts with MITRE ATT&CK, block IP / quarantine branch device / revoke sessions / acknowledge / declare incident; containment on re-run (incl. Mirai on branch CCTV CAM-03 → quarantine) | §3.7, §3.4 | Ch15 | Cloud, IoT & network (5) |
| 6b | **Live activity `/staff/activity`** | SSE window onto the backend: HTTP access log + DB-write feed; the two demo scripts drive real traffic here; same lines on server stdout | §3.7 | Ch15 | Cloud, IoT & network (5) |
| 10 | **Phishing (red vs blue)** `/staff/phish`, `/staff/phish/mailbox`, `/staff/phish/campaign/:id` | Security awareness exercise: compose lure → gateway (DMARC, score, quarantine, banners, URL protection) → staff mailbox → look-alike sign-in page (values never stored) → Report phish → SOC → purge; controls ON/OFF; funnel | §4.1, §3.7, R1 | Ch18 | Email & e-commerce (3) |
| 12 | **SQL injection (red vs blue)** `/staff/lab/sqli`, `/staff/store` | Pre-release NetBanking build (branch locator, transaction lookup, login) on the isolated AppSec test range; exact SQL + leaked rows; IDS alerts with source IP/payload; block IP, WAF rule, patched build | §4.2–4.3, R5 | Ch19, Ch15 | Email & e-commerce (3) |
| 21 | Audit log `/staff/audit` | SHA-256 hash chain; verify, tamper, restore | §3.7; PCI DSS 10 | — | Report / presentation (3) |
| 22 | Users, MFA & sessions `/staff/security` | MFA status, lockouts, unlock, RBAC matrix, data reset | §4.3 | — | Report / presentation (3) |
| 23 | DB inspector `/staff/admin/db` | Real rows: scrypt, device claims, audit chain, change highlighting | Evidence | — | Report / presentation (3) |

## Red team vs blue team segments

| Segment | Red team action | Blue team detection | Blue team response | Proof it worked |
|---|---|---|---|---|
| Phishing (R1) | Look-alike `neornbank.in` / punycode / exact-spoof lure to staff | DMARC result, gateway score, SOC alert on Report-phish | Controls ON (reject / quarantine / banners / URL protection), purge | Funnel: delivered → 0, submitted → 0; look-alike page blocked |
| SQL injection (R5) | Tautology, UNION, schema, error-based, auth bypass (**also `npm run demo:sqli` — real HTTP**) | IDS SID 1000005 alert with source IP + payload | Block IP (real 403), WAF rule, patched build | Same payload: dropped / 403 / bound as data, no rows leaked |
| Brute force / stuffing (R3) | SOC scenarios (back-office brute force, `/netbanking/login` stuffing), **and `npm run demo:bruteforce` — real `POST /staff/login`** | SIDs 1000002–1000004; real lockout path | Block IP; per-account lockout (`locked_until`) | Re-run: all events dropped; correct password refused 423 while locked |
| Branch device botnet (R8) | Mirai scenario on CCTV CAM-03 | SIDs 1000007, 1000008 | Quarantine to VLAN 99 (deny-all firewall rule) | Re-run: contained / nothing to detect |
| Insider exfiltration (R11) | Exfil scenario from an operations PC | Anomaly SID 1000009 (z-score) | Declare incident (escalate to on-call) | Alert escalated; block IP available |

## Two-terminal live run (real traffic on the live server + DB)

All traffic stays on `127.0.0.1`.

```
Terminal 1:  npm run seed   &&  npm start      # prints a [activity] line per request + DB write
Terminal 2:  npm run demo:bruteforce           # then:  npm run demo:sqli
Browser:     https://127.0.0.1:9445/staff/activity   (or /staff/attack, /staff/soc)
```

| Segment | Script | Real request(s) | Server/DB state that changes | Proof on screen |
|---|---|---|---|---|
| **Brute force → lockout** | `npm run demo:bruteforce` | 5× `POST /staff/login` wrong + 1 correct, for the `analyst` account | `users.failed_attempts`, `users.locked_until`; correct password then **HTTP 423** | Live activity: `POST /staff/login 423` + `DB UPDATE users`; `/staff/security` shows the lockout |
| **SQL injection → block → patch** | `npm run demo:sqli` | admin sign-in, then `POST /staff/store/live` (UNION, auth bypass), **Block IP**, **patched build** | `alerts` rows; `fw_dynamic` deny rule → next request **403**; `settings.sqli.build` → patched | Live activity: `POST /staff/store/live` (src 192.0.2.45, verdict ids-alert → fw-deny); SOC alert queue; staff tables + audit chain unchanged |

The vulnerable SQL runs only on the isolated in-memory test range (`lib/sqli.js`), never on the portal or net banking tables.

## RBAC

| Role | User | Can |
|---|---|---|
| Security Admin / CISO | `admin` (TOTP) | everything incl. SOC, labs, risk edits, DB inspector, reset |
| Privacy / Compliance Officer | `dpo` (TOTP) | view screens and the audit log |
| Read-only (Internal Audit) | `viewer` | view screens and audit log; run stateless analysers |
| Read-only (SOC analyst) | `analyst` | password-only; target of `npm run demo:bruteforce` |
| Anonymous | — | browse read-only screens, staff mailbox |
