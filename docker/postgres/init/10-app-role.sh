#!/bin/sh
set -eu

# This runs only when the official postgres image initializes an empty volume.
# psql variables are quoted as SQL literals/identifiers rather than interpolated
# into SQL by Python or by an untrusted shell string.
psql --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
    --set=app_user="$THREATSTREAM_DB_USER" \
    --set=app_password="$THREATSTREAM_DB_PASSWORD" \
    --set=app_database="$POSTGRES_DB" <<'SQL'
SELECT format('CREATE ROLE %I LOGIN PASSWORD %L', :'app_user', :'app_password') \gexec
SELECT format('GRANT CONNECT ON DATABASE %I TO %I', :'app_database', :'app_user') \gexec
GRANT USAGE, CREATE ON SCHEMA public TO :"app_user";
SQL
