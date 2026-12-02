-- Migration 001: minimal synthetic payor registry (F-003), for databases created before 2026-12-01.
-- Fresh installs get the same result from db/init/*. Safe to run more than once (idempotent).
-- Run as the admin role:
--   docker compose exec -T db psql -v ON_ERROR_STOP=1 -U claims_admin -d claims -f - < api/db/migrations/001-payor-registry.sql
BEGIN;

CREATE TABLE IF NOT EXISTS payors (
    code       text        PRIMARY KEY CHECK (code ~ '^PAYOR-SYN-[0-9]{3}$'),
    name       text        NOT NULL CHECK (char_length(name) BETWEEN 2 AND 200),
    created_at timestamptz NOT NULL DEFAULT now()
);

INSERT INTO payors (code, name) VALUES
  ('PAYOR-SYN-001', 'Synthetic Payor Alpha'),
  ('PAYOR-SYN-002', 'Synthetic Payor Beta')
ON CONFLICT (code) DO NOTHING;

-- Fails (and rolls back) if any existing claim references an unregistered payor: nothing is silently dropped.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'claims_payor_code_fkey') THEN
    ALTER TABLE claims ADD CONSTRAINT claims_payor_code_fkey FOREIGN KEY (payor_code) REFERENCES payors (code);
  END IF;
END $$;

GRANT SELECT ON payors TO claims_app;

COMMIT;
