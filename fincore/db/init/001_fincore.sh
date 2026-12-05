#!/bin/sh
# Runs once on first initialisation of the Fincore Postgres volume. This database belongs to the real
# Fincore service only: it shares no role, password, network or data with the BearTrap honeytrap database.
set -eu
: "${FINCORE_APP_DB_PASSWORD:?FINCORE_APP_DB_PASSWORD must be set}"

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
     -v app_pw="$FINCORE_APP_DB_PASSWORD" <<'EOSQL'
CREATE ROLE fincore_app LOGIN PASSWORD :'app_pw'
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;

CREATE TABLE users (
    id         SERIAL PRIMARY KEY,
    username   VARCHAR(32) NOT NULL UNIQUE,
    full_name  VARCHAR(80) NOT NULL,
    pw_hash    TEXT NOT NULL,                       -- scrypt$n$r$p$salt$hash, never a plain password
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE accounts (
    id          SERIAL PRIMARY KEY,
    user_id     INT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    name        VARCHAR(60) NOT NULL,
    last4       CHAR(4) NOT NULL,
    currency    CHAR(3) NOT NULL DEFAULT 'USD',
    UNIQUE (user_id, name)
);

CREATE TABLE transactions (
    id           BIGSERIAL PRIMARY KEY,
    account_id   INT NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    posted_on    DATE NOT NULL,
    description  VARCHAR(120) NOT NULL,
    amount_cents BIGINT NOT NULL                    -- positive = credit, negative = debit
);
CREATE INDEX transactions_account_idx ON transactions (account_id, posted_on DESC, id DESC);

GRANT SELECT, INSERT ON users, accounts, transactions TO fincore_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO fincore_app;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO fincore_app;
EOSQL
