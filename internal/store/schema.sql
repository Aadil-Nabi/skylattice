-- LatticeDroid schema. Sensitive columns store ciphertext tokens (the *_enc
-- columns), never plaintext. Run idempotently on startup.

CREATE TABLE IF NOT EXISTS customers (
    id          uuid PRIMARY KEY,
    name        text        NOT NULL,
    email       text        NOT NULL,
    dob_enc     text,
    phone_enc   text,
    address_enc text,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS payments (
    id              uuid PRIMARY KEY,
    customer_id     uuid        NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
    cardholder      text        NOT NULL,
    card_number_enc text        NOT NULL,
    card_last4      text        NOT NULL,
    expiry_enc      text        NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now()
);

-- One payment record per customer (upsert on write).
CREATE UNIQUE INDEX IF NOT EXISTS payments_customer_uniq ON payments (customer_id);

-- Audit log: every mutation writes a row with a cryptographic integrity
-- signature over its payload (the signatures seam the PQC migration replaces).
CREATE TABLE IF NOT EXISTS audit_log (
    id         uuid PRIMARY KEY,
    action     text        NOT NULL,
    entity     text        NOT NULL,
    entity_id  uuid,
    payload    text        NOT NULL,
    signature  text        NOT NULL,
    signed_at  timestamptz NOT NULL DEFAULT now()
);
