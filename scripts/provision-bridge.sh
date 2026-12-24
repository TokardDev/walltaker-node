#!/bin/sh
set -eu
[ -n "${BRIDGE_DB_USER:-}" ] && [ -n "${BRIDGE_DB_PASSWORD:-}" ] || exit 0
psql --set=ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  --set=bridge_user="$BRIDGE_DB_USER" --set=bridge_password="$BRIDGE_DB_PASSWORD" \
  --set=database_name="$POSTGRES_DB" <<'SQL'
SELECT format('CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION', :'bridge_user')
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = :'bridge_user') \gexec
SELECT format('ALTER ROLE %I PASSWORD %L', :'bridge_user', :'bridge_password') \gexec
SELECT format('GRANT CONNECT ON DATABASE %I TO %I', :'database_name', :'bridge_user') \gexec
SELECT format('GRANT USAGE ON SCHEMA public TO %I', :'bridge_user') \gexec
SELECT format('GRANT SELECT, INSERT, UPDATE ON node_bridge_peers, node_bridge_actors TO %I', :'bridge_user') \gexec
SQL
