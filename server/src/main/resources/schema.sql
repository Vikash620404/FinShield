-- FinShield schema (PostgreSQL). Sensitive values are stored only hashed or encrypted.
-- Times are epoch milliseconds (BIGINT). Runs on every start; every statement is idempotent.

CREATE TABLE IF NOT EXISTS users (
  id            TEXT PRIMARY KEY,
  email         TEXT NOT NULL UNIQUE,
  pw_hash       TEXT NOT NULL,          -- scrypt output, base64
  pw_salt       TEXT NOT NULL,          -- 16 random bytes, base64
  failed        INTEGER NOT NULL DEFAULT 0,
  locked_until  BIGINT,
  created_at    BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS refresh_tokens (
  id           TEXT PRIMARY KEY,
  user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash   TEXT NOT NULL UNIQUE,    -- SHA-256 of the token; the token itself is never stored
  family_id    TEXT NOT NULL,
  device       TEXT,
  expires_at   BIGINT NOT NULL,
  revoked      INTEGER NOT NULL DEFAULT 0,
  replaced_by  TEXT,                    -- set when the token has been used once
  created_at   BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_rt_family ON refresh_tokens(family_id);
CREATE INDEX IF NOT EXISTS idx_rt_user ON refresh_tokens(user_id);

CREATE TABLE IF NOT EXISTS denylist (
  jti         TEXT PRIMARY KEY,
  expires_at  BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit (
  id       BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  user_id  TEXT,
  event    TEXT NOT NULL,
  ip       TEXT,
  detail   JSONB,                       -- never passwords, tokens or full card numbers
  ts       BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_user ON audit(user_id, ts);

-- Phase 2: Card Vault. There is no CVV column on purpose (PCI DSS 3.3.1).
CREATE TABLE IF NOT EXISTS cards (
  id           TEXT PRIMARY KEY,        -- tok_... : the only handle the app ever sees
  user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  brand        TEXT NOT NULL,
  bin          TEXT NOT NULL,           -- first 6 digits
  last4        TEXT NOT NULL,
  pan_length   INTEGER NOT NULL,
  exp_month    INTEGER NOT NULL,
  exp_year     INTEGER NOT NULL,
  holder       TEXT NOT NULL,
  pan_iv       TEXT NOT NULL,           -- 12 random bytes, base64
  pan_ct       TEXT NOT NULL,           -- AES-256-GCM ciphertext + 16-byte tag, base64; AAD = id|user_id
  kid          TEXT NOT NULL,           -- which data-encryption key (dek-N) encrypted it
  fingerprint  TEXT NOT NULL,           -- HMAC-SHA256(pan) for the duplicate check
  created_at   BIGINT NOT NULL,
  UNIQUE (user_id, fingerprint)
);
CREATE INDEX IF NOT EXISTS idx_cards_user ON cards(user_id);
CREATE INDEX IF NOT EXISTS idx_cards_kid ON cards(kid);

CREATE TABLE IF NOT EXISTS charges (
  id            TEXT PRIMARY KEY,
  card_id       TEXT NOT NULL REFERENCES cards(id) ON DELETE CASCADE,
  user_id       TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  amount_cents  BIGINT NOT NULL,
  currency      TEXT NOT NULL,
  status        TEXT NOT NULL,          -- approved | declined
  auth_code     TEXT,
  reason        TEXT,
  created_at    BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_charges_card ON charges(card_id, created_at);

-- Phase 4: end-to-end encrypted P2P payment requests. The server stores and relays them but
-- cannot read them: content is AES-GCM encrypted on the sender's phone, the AES key is wrapped
-- for the receiver's and the sender's device RSA keys, and only the sender's signature is checked here.
ALTER TABLE users ADD COLUMN IF NOT EXISTS public_key_jwk TEXT;          -- device RSA public key (JWK)
ALTER TABLE users ADD COLUMN IF NOT EXISTS public_key_thumbprint TEXT;   -- RFC 7638 SHA-256 thumbprint

CREATE TABLE IF NOT EXISTS payment_requests (
  id          TEXT PRIMARY KEY,         -- pr_...
  from_user   TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  to_user     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  from_jwk    TEXT NOT NULL,            -- sender's public key at send time (receiver verifies with it)
  to_kid      TEXT NOT NULL,            -- thumbprint of the receiver key kTo was wrapped for
  envelope    TEXT NOT NULL,            -- JSON {iv, ct, kTo, kFrom}: opaque to the server
  signature   TEXT NOT NULL,            -- RSA-SHA256 by the sender over the envelope
  status      TEXT NOT NULL,            -- pending | paid | declined
  created_at  BIGINT NOT NULL,
  updated_at  BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pr_to ON payment_requests(to_user, created_at);
CREATE INDEX IF NOT EXISTS idx_pr_from ON payment_requests(from_user, created_at);

-- Phase 5: offline payment tokens. The token itself is an ES256 JWT held by the customer's phone;
-- this table only tracks its lifecycle so each token can be redeemed once.
CREATE TABLE IF NOT EXISTS offline_tokens (
  jti            TEXT PRIMARY KEY,
  user_id        TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  card_id        TEXT NOT NULL REFERENCES cards(id) ON DELETE CASCADE,  -- vault card charged on redemption
  amount_limit   BIGINT NOT NULL,       -- cents
  currency       TEXT NOT NULL,
  expires_at     BIGINT NOT NULL,
  created_at     BIGINT NOT NULL,
  revoked_at     BIGINT,
  redeemed_at    BIGINT,
  redeemed_by    TEXT REFERENCES users(id) ON DELETE SET NULL,
  merchant       TEXT,
  amount         BIGINT,                -- cents actually charged
  charge_id      TEXT
);
CREATE INDEX IF NOT EXISTS idx_offline_user ON offline_tokens(user_id, created_at);
