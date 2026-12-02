#!/bin/sh
# Creates the least-privilege application role. Runs once, on first database initialisation.
# The password comes from the environment (APP_DB_PASSWORD, set in the git-ignored .env file).
# The role can read and write rows, but can't delete them, change the schema or touch other roles.
set -eu

# Prefer a Docker secret file (D-018); fall back to the environment variable for older setups.
if [ -n "${APP_DB_PASSWORD_FILE:-}" ] && [ -r "$APP_DB_PASSWORD_FILE" ]; then
  APP_DB_PASSWORD="$(cat "$APP_DB_PASSWORD_FILE")"
fi
if [ -z "${APP_DB_PASSWORD:-}" ]; then
  echo "APP_DB_PASSWORD (or APP_DB_PASSWORD_FILE) is not set" >&2
  exit 1
fi

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
     --set=app_password="$APP_DB_PASSWORD" <<'EOSQL'
CREATE ROLE claims_app LOGIN PASSWORD :'app_password'
  NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT CONNECTION LIMIT 20;

-- Nobody but the owner may create objects in the public schema.
REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON DATABASE claims FROM PUBLIC;
GRANT CONNECT ON DATABASE claims TO claims_app;
GRANT USAGE ON SCHEMA public TO claims_app;

GRANT SELECT, INSERT, UPDATE ON providers, claims TO claims_app;
GRANT SELECT, INSERT ON claim_events TO claims_app;
GRANT SELECT ON payors TO claims_app;   -- read-only: the API can't create or change payors

ALTER ROLE claims_app SET statement_timeout = '5s';
EOSQL
