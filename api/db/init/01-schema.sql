-- Schema for the Healthcare Claims Platform. Runs once, when the database volume is first created.
-- Tables are owned by the admin role (POSTGRES_USER). The application connects as the separate,
-- less-privileged role claims_app (created in 02-app-role.sh).
-- CHECK constraints repeat the API's validation rules (defence in depth): even a bug or a direct
-- database write can't store a non-synthetic identifier or an invalid status.

CREATE TABLE providers (
    id                  uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    name                text        NOT NULL CHECK (char_length(name) BETWEEN 2 AND 200),
    provider_type       text        NOT NULL CHECK (provider_type IN ('HOSPITAL', 'CLINIC', 'PHARMACY', 'LABORATORY')),
    registration_number text        NOT NULL UNIQUE CHECK (registration_number ~ '^SYN-REG-[0-9]{6}$'),
    county              text        NOT NULL CHECK (char_length(county) BETWEEN 3 AND 40),
    contact_email       text        NOT NULL CHECK (contact_email ~ '@example\.(com|org|net)$'),
    registered_by       text        NOT NULL,
    created_at          timestamptz NOT NULL DEFAULT now()
);

-- Minimal synthetic payor registry (F-003). Claims may only be addressed to a registered payor.
-- Payors are managed by the database administrator; the application can only read this table.
CREATE TABLE payors (
    code       text        PRIMARY KEY CHECK (code ~ '^PAYOR-SYN-[0-9]{3}$'),
    name       text        NOT NULL CHECK (char_length(name) BETWEEN 2 AND 200),
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE claims (
    id              uuid          PRIMARY KEY DEFAULT gen_random_uuid(),
    provider_id     uuid          NOT NULL REFERENCES providers (id),
    payor_code      text          NOT NULL CHECK (payor_code ~ '^PAYOR-SYN-[0-9]{3}$')
                                  CONSTRAINT claims_payor_code_fkey REFERENCES payors (code),
    member_number   text          NOT NULL CHECK (member_number ~ '^SYN-MEM-[0-9]{6}$'),
    service_date    date          NOT NULL,
    diagnosis_codes text[]        NOT NULL CHECK (cardinality(diagnosis_codes) BETWEEN 1 AND 10),
    total_amount    numeric(12,2) NOT NULL CHECK (total_amount > 0 AND total_amount <= 10000000),
    currency        char(3)       NOT NULL CHECK (currency = 'KES'),
    status          text          NOT NULL DEFAULT 'SUBMITTED'
                                  CHECK (status IN ('SUBMITTED', 'UNDER_REVIEW', 'APPROVED', 'REJECTED', 'PAID')),
    submitted_by    text          NOT NULL,
    created_at      timestamptz   NOT NULL DEFAULT now(),
    updated_at      timestamptz   NOT NULL DEFAULT now()
);
CREATE INDEX claims_provider_idx ON claims (provider_id, created_at DESC);
CREATE INDEX claims_payor_idx    ON claims (payor_code, created_at DESC);

-- Append-only status history ("track" a claim). The app role can INSERT and SELECT, never UPDATE or DELETE.
CREATE TABLE claim_events (
    id         bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    claim_id   uuid        NOT NULL REFERENCES claims (id),
    status     text        NOT NULL CHECK (status IN ('SUBMITTED', 'UNDER_REVIEW', 'APPROVED', 'REJECTED', 'PAID')),
    changed_by text        NOT NULL,
    reason     text        CHECK (reason IS NULL OR char_length(reason) <= 200),
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX claim_events_claim_idx ON claim_events (claim_id, created_at);
