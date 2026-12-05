-- Target-aware defence rules. Idempotent. Run by the one-shot `db-migrate` service with the admin role.
-- 'honeynet' = engine may auto-apply (existing behaviour); 'real' = a real production server, never auto-applied.
ALTER TABLE rules ADD COLUMN IF NOT EXISTS target TEXT NOT NULL DEFAULT 'honeynet';

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'rules_target_check' AND conrelid = 'rules'::regclass) THEN
        ALTER TABLE rules ADD CONSTRAINT rules_target_check CHECK (target IN ('honeynet', 'real'));
    END IF;
END $$;

GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO beartrap_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO beartrap_app;
