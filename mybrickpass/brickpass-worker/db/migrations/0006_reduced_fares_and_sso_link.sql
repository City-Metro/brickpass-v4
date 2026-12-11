-- MyBrickPass: reduced-fare programs (Senior / Student K-12 / LIFE) + permanent Authentik account link.
-- Additive only: no existing column, table or row is changed or removed.
-- Run once against the production D1 database BEFORE deploying the new Worker:
--   npx wrangler d1 execute <DB_NAME> --remote --file=db/migrations/0006_reduced_fares_and_sso_link.sql
-- (or paste it into the D1 console in the Cloudflare dashboard).

-- 1. Remember which Authentik account owns a user row, so a person whose row was first
--    created by the old Google ("google:…") or Yahoo ("yahoo:…") sign-in keeps that same
--    account forever once they sign in through Authentik — even if their email later changes.
ALTER TABLE users ADD COLUMN authentik_sub TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_authentik_sub ON users(authentik_sub);
CREATE INDEX IF NOT EXISTS idx_users_email_nocase ON users(email COLLATE NOCASE);

-- 2. A card's fare category. 'standard' keeps today's behavior for every existing card.
ALTER TABLE cards ADD COLUMN fare_category TEXT NOT NULL DEFAULT 'standard';  -- standard | senior | student | life
ALTER TABLE cards ADD COLUMN fare_category_expires_at INTEGER;                -- unix seconds; NULL = no expiry

-- 3. Reduced-fare applications, reviewed by hand in the admin portal.
CREATE TABLE IF NOT EXISTS reduced_fare_applications (
  id            TEXT PRIMARY KEY,
  user_id       TEXT NOT NULL,
  card_number   TEXT NOT NULL,
  program       TEXT NOT NULL CHECK (program IN ('senior', 'student', 'life')),
  full_name     TEXT NOT NULL,
  address_line1 TEXT NOT NULL,
  address_line2 TEXT,
  city          TEXT NOT NULL,
  state         TEXT NOT NULL,
  postal_code   TEXT NOT NULL,
  email         TEXT NOT NULL,
  phone         TEXT NOT NULL,
  school_name   TEXT,                                   -- students only
  status        TEXT NOT NULL DEFAULT 'pending',        -- pending | appointment | approved | denied | withdrawn | revoked | replaced
  admin_note    TEXT,                                   -- shown to the applicant
  reviewed_by   TEXT,
  reviewed_at   INTEGER,
  created_at    INTEGER NOT NULL,
  updated_at    INTEGER
);
CREATE INDEX IF NOT EXISTS idx_rfa_user   ON reduced_fare_applications(user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_rfa_card   ON reduced_fare_applications(card_number);
CREATE INDEX IF NOT EXISTS idx_rfa_status ON reduced_fare_applications(status, created_at);

-- Speeds up the LIFE "free rides used this month" count and the transfer-window check.
CREATE INDEX IF NOT EXISTS idx_txn_card_type_time ON transactions(card_number, type, created_at);
