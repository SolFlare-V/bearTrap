-- Defence automation (auto-apply vaccination). Idempotent: safe to run on a fresh or an existing database.
-- Run by the one-shot `db-migrate` service with the admin role, because the application role has no DDL rights.

ALTER TABLE rules ADD COLUMN IF NOT EXISTS auto        BOOLEAN     NOT NULL DEFAULT FALSE;  -- applied by the engine, not a person
ALTER TABLE rules ADD COLUMN IF NOT EXISTS expires_at  TIMESTAMPTZ;                          -- auto rules always expire
ALTER TABLE rules ADD COLUMN IF NOT EXISTS hold_reason TEXT;                                 -- why a rule is waiting for a person

-- Every apply, undo, hold, expiry and pause is written here, so the defence activity can be reviewed afterwards.
CREATE TABLE IF NOT EXISTS defense_audit (
    id         SERIAL PRIMARY KEY,
    rule_id    INT,
    action     VARCHAR(20) NOT NULL,    -- auto_apply | hold | undo | approve | expire | renew | pause | resume | failed
    actor      VARCHAR(12) NOT NULL,    -- engine | defender
    detail     TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_defense_audit_created ON defense_audit (created_at DESC);

CREATE TABLE IF NOT EXISTS app_settings (
    key   VARCHAR(40) PRIMARY KEY,
    value TEXT NOT NULL
);

GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO beartrap_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO beartrap_app;
