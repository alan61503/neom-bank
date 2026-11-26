'use strict';
/*
 * Net banking schema (all tables prefixed nb_). Called from lib/db.js init() with
 * the raw database handle. Money is always integer paise. Customer balances carry
 * a CHECK constraint so the database itself refuses a negative balance; internal
 * GL (settlement) accounts are exempt because they hold the other leg of each entry.
 */
function init(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS nb_customers (
      id TEXT PRIMARY KEY,                       -- Customer ID (8-10 digits)
      name TEXT NOT NULL,
      segment TEXT NOT NULL DEFAULT 'Individual',
      senior INTEGER NOT NULL DEFAULT 0,
      home_branch TEXT NOT NULL,
      mobile_enc TEXT, email_enc TEXT, pan_enc TEXT, address_enc TEXT,   -- AES-256-GCM sealed JSON
      password_hash TEXT NOT NULL,               -- scrypt
      pw_history TEXT NOT NULL DEFAULT '[]',     -- previous scrypt hashes (JSON)
      pw_changed_at TEXT,
      totp_enabled INTEGER NOT NULL DEFAULT 0,
      totp_secret_enc TEXT,                      -- sealed base32 secret
      totp_pending_enc TEXT,
      totp_last_step INTEGER NOT NULL DEFAULT 0, -- replay protection
      failed_attempts INTEGER NOT NULL DEFAULT 0,
      lock_level INTEGER NOT NULL DEFAULT 0,     -- progressive lockout tier
      locked_until TEXT,
      last_login_at TEXT, last_login_ip TEXT,
      prev_login_at TEXT, prev_login_ip TEXT,
      daily_limit_paise INTEGER NOT NULL DEFAULT 50000000,
      alert_prefs TEXT NOT NULL DEFAULT '{}',
      status TEXT NOT NULL DEFAULT 'ACTIVE',
      created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS nb_login_guard (
      login_key TEXT PRIMARY KEY, failed_attempts INTEGER NOT NULL DEFAULT 0,
      lock_level INTEGER NOT NULL DEFAULT 0, locked_until TEXT, updated_at TEXT NOT NULL);

    CREATE TABLE IF NOT EXISTS nb_accounts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      customer_id TEXT,                          -- NULL for internal GL accounts
      number TEXT UNIQUE NOT NULL,
      type TEXT NOT NULL,                        -- SAVINGS | CURRENT | GL
      product TEXT NOT NULL,
      branch_ifsc TEXT NOT NULL,
      balance_paise INTEGER NOT NULL DEFAULT 0,
      status TEXT NOT NULL DEFAULT 'ACTIVE',
      nominee TEXT,
      opened_at TEXT NOT NULL,
      CHECK (type = 'GL' OR balance_paise >= 0)
    );
    CREATE INDEX IF NOT EXISTS ix_nb_accounts_cust ON nb_accounts(customer_id);

    CREATE TABLE IF NOT EXISTS nb_txns (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      account_id INTEGER NOT NULL REFERENCES nb_accounts(id),
      ref TEXT NOT NULL,                         -- journal reference shared by both legs
      posted_at TEXT NOT NULL,
      dir TEXT NOT NULL CHECK (dir IN ('DR','CR')),
      amount_paise INTEGER NOT NULL CHECK (amount_paise > 0),
      balance_after INTEGER NOT NULL,
      channel TEXT NOT NULL,
      category TEXT NOT NULL DEFAULT 'Other',
      narration TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS ix_nb_txns_acct ON nb_txns(account_id, posted_at);
    CREATE INDEX IF NOT EXISTS ix_nb_txns_ref ON nb_txns(ref);

    CREATE TABLE IF NOT EXISTS nb_beneficiaries (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      customer_id TEXT NOT NULL,
      kind TEXT NOT NULL,                        -- NEOM | OTHER
      nickname TEXT NOT NULL,
      name TEXT NOT NULL,
      account_enc TEXT NOT NULL,                 -- sealed full account number
      account_last4 TEXT NOT NULL,
      ifsc TEXT NOT NULL,
      bank_name TEXT NOT NULL,
      target_account_id INTEGER,                 -- resolved for NEOM beneficiaries
      status TEXT NOT NULL,                      -- PENDING | ACTIVE | DELETED
      created_at TEXT NOT NULL,
      activated_at TEXT,
      cooling_until TEXT
    );
    CREATE INDEX IF NOT EXISTS ix_nb_benef_cust ON nb_beneficiaries(customer_id);

    CREATE TABLE IF NOT EXISTS nb_billers (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      customer_id TEXT NOT NULL,
      category TEXT NOT NULL,
      provider TEXT NOT NULL,
      consumer_enc TEXT NOT NULL,
      consumer_mask TEXT NOT NULL,
      nickname TEXT NOT NULL,
      due_paise INTEGER NOT NULL DEFAULT 0,
      due_date TEXT,
      bill_period TEXT,
      status TEXT NOT NULL DEFAULT 'ACTIVE',
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS nb_payments (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      ref TEXT UNIQUE NOT NULL,
      idem_key TEXT UNIQUE NOT NULL,             -- one execution per authorised request
      customer_id TEXT NOT NULL,
      kind TEXT NOT NULL,                        -- OWN | NEOM | NEFT | IMPS | BILL | CARD
      from_account_id INTEGER NOT NULL,
      to_account_id INTEGER,
      beneficiary_id INTEGER, biller_id INTEGER, card_id INTEGER,
      payee_name TEXT NOT NULL,
      payee_detail TEXT NOT NULL,                -- masked only
      amount_paise INTEGER NOT NULL CHECK (amount_paise > 0),
      remarks TEXT,
      status TEXT NOT NULL,
      utr TEXT,
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS ix_nb_pay_cust ON nb_payments(customer_id, created_at);

    CREATE TABLE IF NOT EXISTS nb_cards (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      customer_id TEXT NOT NULL,
      kind TEXT NOT NULL,                        -- DEBIT | CREDIT
      product TEXT NOT NULL,
      account_id INTEGER,                        -- linked account (debit)
      last4 TEXT NOT NULL,
      pan_fp TEXT NOT NULL,                      -- HMAC fingerprint; full number never stored
      exp_month INTEGER NOT NULL, exp_year INTEGER NOT NULL,
      name_on_card TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'ACTIVE',     -- ACTIVE | TEMP_BLOCKED | HOTLISTED
      block_reason TEXT,
      atm_on INTEGER NOT NULL DEFAULT 1, pos_on INTEGER NOT NULL DEFAULT 1, online_on INTEGER NOT NULL DEFAULT 1,
      intl_on INTEGER NOT NULL DEFAULT 0, contactless_on INTEGER NOT NULL DEFAULT 1,
      atm_limit INTEGER NOT NULL DEFAULT 4000000, pos_limit INTEGER NOT NULL DEFAULT 10000000, online_limit INTEGER NOT NULL DEFAULT 10000000,
      credit_limit INTEGER, outstanding INTEGER NOT NULL DEFAULT 0,
      stmt_balance INTEGER NOT NULL DEFAULT 0, min_due INTEGER NOT NULL DEFAULT 0, stmt_date TEXT, due_date TEXT,
      reward_points INTEGER NOT NULL DEFAULT 0,
      issued_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS nb_card_txns (
      id INTEGER PRIMARY KEY AUTOINCREMENT, card_id INTEGER NOT NULL, posted_at TEXT NOT NULL,
      dir TEXT NOT NULL, amount_paise INTEGER NOT NULL, merchant TEXT NOT NULL, category TEXT NOT NULL DEFAULT 'Other');

    CREATE TABLE IF NOT EXISTS nb_deposits (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      customer_id TEXT NOT NULL,
      number TEXT UNIQUE NOT NULL,
      account_id INTEGER NOT NULL,               -- funding / payout account
      principal_paise INTEGER NOT NULL CHECK (principal_paise > 0),
      rate_bps INTEGER NOT NULL,
      tenure_days INTEGER NOT NULL,
      opened_at TEXT NOT NULL,
      maturity_date TEXT NOT NULL,
      maturity_paise INTEGER NOT NULL,
      status TEXT NOT NULL DEFAULT 'ACTIVE',     -- ACTIVE | CLOSED
      closed_at TEXT, closure_paise INTEGER, closure_bps INTEGER
    );

    CREATE TABLE IF NOT EXISTS nb_requests (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      ref TEXT UNIQUE NOT NULL,
      customer_id TEXT NOT NULL,
      type TEXT NOT NULL,                        -- CHEQUE_BOOK | STOP_CHEQUE | CONTACT_UPDATE | CARD_REPLACEMENT
      account_id INTEGER, card_id INTEGER,
      summary TEXT NOT NULL,
      status TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS nb_sessions (
      id TEXT PRIMARY KEY,
      customer_id TEXT NOT NULL,
      created_at TEXT NOT NULL,
      last_seen TEXT NOT NULL,
      ip TEXT, device TEXT,
      ended_at TEXT, end_reason TEXT
    );
    CREATE TABLE IF NOT EXISTS nb_login_events (
      id INTEGER PRIMARY KEY AUTOINCREMENT, customer_id TEXT NOT NULL, at TEXT NOT NULL,
      ip TEXT, device TEXT, outcome TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS nb_notifications (
      id INTEGER PRIMARY KEY AUTOINCREMENT, customer_id TEXT NOT NULL, at TEXT NOT NULL,
      kind TEXT NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL, read_at TEXT);
    CREATE INDEX IF NOT EXISTS ix_nb_notif_cust ON nb_notifications(customer_id, id);
  `);
}

const TABLES = ['nb_customers', 'nb_login_guard', 'nb_accounts', 'nb_txns', 'nb_beneficiaries', 'nb_billers', 'nb_payments',
  'nb_cards', 'nb_card_txns', 'nb_deposits', 'nb_requests', 'nb_sessions', 'nb_login_events', 'nb_notifications'];

module.exports = { init, TABLES };
