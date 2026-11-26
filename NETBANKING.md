# Neom Bank: public website and customer net banking

The customer side of Neom Bank: the public website at `/` and net banking at `/netbanking`.
The staff security portal lives at `/staff` (separate session cookie, separate login).

## Run it

```bash
npm run seed       # recreate the database (staff users + bank customers, accounts, history)
npm start          # https://127.0.0.1:9445  (or http://127.0.0.1:9082 without certs)
```

Open `/` for the website, click **Login** (or go to `/netbanking/login`).

## Customer logins

| Customer ID | Name | Password | What they have |
|---|---|---|---|
| `51204471` | Ananya Iyer (Bengaluru) | `Neom@Ananya1` | Salary account, debit + Platinum credit card, FD, 3 billers, payees: Rohan, Meera (Neom), landlord (other bank) |
| `51209388` | Rohan Mehta (Mumbai) | `Neom@Rohan2` | Savings, debit + Rewards credit card, payee: Ananya |
| `51213042` | Kavya Reddy (Hyderabad) | `Neom@Kavya3` | Savings **and** business current account, payee: Rathore Handicrafts |
| `51217756` | Arjun Nair (Kochi) | `Neom@Arjun4` | Savings, payee: Fatima |
| `51221604` | Meera Krishnan (Chennai, senior citizen) | `Neom@Meera5` | Senior citizens savings, 2 FDs (+0.50% rate) |
| `51226819` | Vikram Singh Rathore (Jaipur) | `Neom@Vikram6` | Business current + privilege savings, Signature credit card, FD |
| `51230527` | Fatima Sheikh (Pune) | `Neom@Fatima7` | Savings, payee: Arjun |

**First login** of each customer shows a QR code: scan it with Google Authenticator / Microsoft
Authenticator / any TOTP app. No phone? While the QR page is open (or any time after linking):

```bash
npm run nb:otp -- 51204471      # prints the current 6-digit code
node scripts/nb-unlock.js 51204471   # clear a lockout (what a branch officer would do)
```

Each code works **once** (replay protection). If you just used a code to log in, wait for the next
one (30 s) before authorising a payment.

## Five-minute demo script

1. **Website** `/`: rates strip, product pages (`/savings-account`, `/cards`, `/loans` with EMI
   calculator, `/deposits` with FD calculator), security advisory, footer with *Employee login*.
2. **Login** as Ananya → QR enrolment → dashboard (balances, spending donut, 60-day balance trend,
   last login, alerts).
3. **Transfer** → *Neom Bank account* → Rohan → ₹2,500 → Review → Authorise with code → Receipt
   with reference number.
4. Log out, log in as **Rohan** (`51209388`): the credit is in his statement and notifications.
5. **Limits**: try ₹2,00,001 (per-transaction limit), more than the balance (insufficient funds).
   **Add a payee** (Arjun, account `104010040634`, IFSC `NEOM0000104`) → activate with a code →
   try ₹30,000 (refused: ₹25,000 cooling-period cap for 24 h).
6. **Cards**: block → card greys out, controls lock; unblock; set ATM limit; report lost (permanent,
   replacement request appears in *Service requests*).
7. **Deposits**: open an FD (rate comes from the published table; senior customers get +0.50%),
   then *Close early* to see the penalty and the credit back.
8. **Statement**: filter by date/type/search, download CSV.
9. **Security**: wrong password 5× → locked (correct password refused while locked, lock grows
   5 → 15 → 60 → 240 min); sessions list with remote sign-out; password change (policy + no reuse).
10. Staff portal → audit log / live activity shows every `nb.*` action as `cust:<Customer ID>`.

## Routes

Public: `/`, `/savings-account`, `/salary-account`, `/current-account`, `/nri`, `/business`,
`/cards`, `/loans`, `/deposits`, `/rates`, `/branches`, `/contact`, `/security-centre`,
`/grievance`, `/about`, `/privacy-policy`, `/terms` (`/personal` → `/`).

Net banking (`/netbanking/…`):

| Area | Routes |
|---|---|
| Sign-in | `login` (GET/POST), `login/enrol`, `login/verify`, `login/cancel`, `logout` (POST), `forgot`, `session/ping` (POST) |
| Overview | `dashboard`, `accounts`, `accounts/:id` (statement), `accounts/:id/statement.csv` |
| Pay | `pay` (GET/POST), `review/:token`, `review/:token/cancel`, `authorise/:token` (GET/POST), `receipt/:ref`, `payments` |
| Payees | `payees`, `payees/new`, `payees` (POST), `payees/:id/activate` (GET/POST), `payees/:id/delete` |
| Bills | `bills`, `bills/new`, `bills` (POST), `bills/:id/pay` (GET/POST), `bills/:id/delete` |
| Cards | `cards`, `cards/:id`, `cards/:id/block`, `unblock`, `hotlist`, `controls`, `cards/:id/pay` |
| Deposits | `deposits`, `deposits/new`, `deposits/review/:token`, `deposits/:id`, `deposits/:id/close` |
| Services | `services`, `services/cheque-book`, `services/stop-cheque`, `services/contact` (OTP) |
| Profile | `profile`, `profile/alerts`, `profile/password`, `profile/authenticator`, `security`, `security/sessions/:sid/revoke`, `security/sessions/revoke-others`, `notifications`, `notifications/read` |

## Security controls (where to find them)

| Control | Implementation |
|---|---|
| Passwords | scrypt (`lib/crypto.js`); policy + last-5 reuse check (`lib/bank/auth.js`) |
| Second factor | RFC 6238 TOTP, QR enrolment, key sealed with AES-256-GCM; replay refused (`totp_last_step`, atomic update) |
| Lockout | 5 failures → 5 / 15 / 60 / 240 min, stored in DB; unknown IDs lock the same way (`nb_login_guard`) → no enumeration |
| Rate limit | per-IP on the login form (`NB_LOGIN_RATE`, default 30 / 5 min) |
| Sessions | own cookie `nb.sid` (path `/netbanking`, HttpOnly, SameSite=Strict); id regenerated after password and after the code; idle timeout (`NB_IDLE_MINUTES`, default 10) with on-screen warning; absolute timeout (`NB_ABSOLUTE_MINUTES`, default 60); server-side session records with remote revoke; `Cache-Control: no-store` |
| CSRF | synchroniser token on every POST (global middleware) |
| Authorisation | every query scoped `WHERE … AND customer_id = ?`; anything else is a 404 written to the audit log (`nb.authz.not_found`) |
| Money | integer paise; guarded debit (`balance >= amount`) + `CHECK (balance_paise >= 0)`; `BEGIN IMMEDIATE` transactions; double-entry journal per reference (`lib/bank/ledger.js`, `verify()`); idempotency key per authorised request (`nb_payments.idem_key UNIQUE`) |
| Payment controls | review page, OTP step-up, per-transaction limits (Neom/NEFT ₹2 lakh, IMPS ₹1 lakh), daily third-party limit ₹5 lakh, new-payee cooling cap ₹25,000 for 24 h (`NB_COOLING_HOURS`) |
| PII | mobile, email, PAN, address, payee/biller account numbers sealed with AES-256-GCM; masked in the UI; cards stored as last 4 + HMAC fingerprint only (no full number, no CVV) |
| CSV export | every cell quoted; cells starting `= + - @ tab CR` prefixed with `'` |
| Audit | `db.audit('cust:<id>', 'nb.…', detail)` into the hash-chained log; details carry references and masked numbers only |
| CSP | no inline script/style/handlers; charts are server-side SVG; icons from one sprite |

## Files

`routes/site.js`, `routes/netbanking.js`, `lib/bank/` (`schema`, `seed`, `ledger`, `ops`, `auth`,
`rates`, `content`, `util`, `view`, `routes-auth`, `routes-money`, `routes-self`), `views/site/`,
`views/nb/`, `public/css/bank.css`, `public/js/bank/`, `public/img/bank/` (logo, mark, icon sprite),
`scripts/nb-otp.js`, `scripts/nb-unlock.js`, `test/bank-*.test.js`.

## Tests

```bash
node --test --test-timeout=60000 test/bank-*.test.js
```

36 tests: sign-in, enrolment, replay, lockout, rate limit, timeouts, revoke, IDOR, CSRF, transfers on
both sides, limits, cooling period, idempotency (concurrent double submit), atomicity under parallel
writers (worker threads), CSV injection, FD maths, card block enforcement, PII encryption, audit hygiene.
