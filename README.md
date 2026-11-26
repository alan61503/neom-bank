# Neom Bank

A full-stack digital banking platform built security-first. One Node.js server runs three things: a public banking website, customer net banking that moves real money between accounts, and an internal Security Operations portal where the bank's defenders run live red-team / blue-team exercises.

> Demonstration build. Neom Bank is a sample institution; all customers, accounts and balances are sample data. No real money moves and no real customer data is used.

## The three parts

| Path | What it is |
|---|---|
| `/` | **Public website** — accounts, cards, loans and deposit products, interest rates, EMI/FD calculators, branch locator. |
| `/netbanking` | **Customer net banking** — Customer-ID + password + authenticator login, then transfers, bill payments, cards, fixed deposits, statements and service requests. Every action is a real, audited transaction on the database. |
| `/staff` | **Security Operations portal** — MFA-gated staff console: risk register (attacker/defender views), a live network attack map, phishing and SQL-injection red-team/blue-team ranges, SOC/IDS monitor, firewall, tamper-evident audit log and encrypted-data inspector. |

## Security highlights

- **Authentication** — scrypt password hashing, mandatory TOTP (RFC 6238) MFA for privileged staff and net-banking customers, replay protection, progressive account lockout and per-IP rate limiting, server-side sessions with regeneration on login and idle/absolute timeouts.
- **Money movement** — transfers run in atomic SQLite transactions with sufficient-funds checks, per-transaction and daily limits, a new-payee cooling period, idempotency (a double-submit can't pay twice) and double-entry ledger rows with a unique reference.
- **Data protection** — AES-256-GCM field encryption at rest for customer PII, with key rotation; full card numbers and CVV are never stored in clear.
- **Integrity & monitoring** — an HMAC hash-chained audit log that detects tampering at the exact entry, a live Server-Sent-Events activity feed, and strict CSP (no inline scripts/styles, no CDNs, no external fonts).
- **Access control** — role-based, deny-by-default authorisation; object-level checks everywhere (another customer's account/card/statement ID returns 404 and is audited — no IDOR).

## Live security demonstrations (staff portal)

The attack demos genuinely exercise the running server and database — they are not front-end mock-ups:

- **Phishing (red vs blue)** — a campaign can send a **real email** (over SMTP, to a single configured inbox) and the blue-team email-authentication controls (DMARC/SPF, gateway scoring, warning banners, URL rewriting) decide whether it is delivered or blocked. Nothing typed on the lookalike page is ever stored. See *Real email* below.
- **SQL injection (red vs blue)** — a live database console shows the real rows; an attack leaks them (with the exact executed SQL highlighted) and a read-only query box lets you confirm the data independently; the WAF, an IP block and a parameterised patched build each stop it, with the real rows shown intact. Runs against an isolated sandbox, never the portal's own tables.
- **Network attack map** — launch an attack and watch it traverse the network diagram (nodes turn compromised), see the blast-radius impact, then click a remediation (block IP, quarantine device to a dead VLAN, push a segmentation rule) and watch it contained live.
- **Account lockout** — `npm run demo:bruteforce` drives real login requests until the account locks in the database and the correct password is refused (HTTP 423).

## Getting started

```bash
npm install
npm run certs        # self-signed TLS certificate (needs openssl; run from Git Bash on Windows)
npm run seed         # (re)creates neom.db with sample data
npm start            # https://127.0.0.1:9445  (http://127.0.0.1:9082 redirects to HTTPS)
```

Open **https://127.0.0.1:9445** and accept the self-signed certificate. Use `127.0.0.1`, not `localhost` (some antivirus products block `https://localhost`).

### Logins

**Staff** (`/staff`) — `admin` / `ChangeMe!Admin1` and `dpo` / `ChangeMe!Dpo1` (both enrol TOTP MFA on first login), `viewer` / `ChangeMe!View1` (read-only). Codes without a phone: `npm run totp -- admin`.

**Customers** (`/netbanking`) — e.g. `51204471` / `Neom@Ananya1`. Full list and a demo script in [NETBANKING.md](NETBANKING.md). Codes without a phone: `npm run nb:otp -- 51204471`.

## Real email for the phishing demo (optional)

By default the phishing campaign uses an in-app mailbox (fully offline). To send a genuine email to your own inbox, set these in a local `.env` (never commit it) — the sender refuses any recipient other than `NEOM_PHISH_TO`:

```
NEOM_SMTP_HOST=smtp.gmail.com
NEOM_SMTP_PORT=465
NEOM_SMTP_USER=you@gmail.com
NEOM_SMTP_PASS=your-16-char-gmail-app-password
NEOM_SMTP_FROM=Neom Bank Security <you@gmail.com>
NEOM_PHISH_TO=you@gmail.com
```

A Gmail App Password requires 2-Step Verification on the Google account (myaccount.google.com → Security → App passwords). See `.env.example`.

## Tests

```bash
npm test     # automated security + functionality tests (all passing)
```

Tests perform the real attacks (brute-force lockout, IDOR, CSRF, SQL injection and isolation, transfer atomicity and idempotency, CSV-injection, audit-tamper detection) against the running application.

## Documentation

- [NETBANKING.md](NETBANKING.md) — customer net banking: logins, routes and where each control lives.
- [STAFF_PORTAL.md](STAFF_PORTAL.md) — the Security Operations portal in detail.
- [DEMO_MAPPING.md](DEMO_MAPPING.md) — the demo walkthrough.

## Licence

MIT — see [LICENSE](LICENSE).
