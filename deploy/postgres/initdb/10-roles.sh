#!/bin/sh
# Runs once, when the Postgres data volume is first created.
#
# Two roles, least privilege:
#   secure_chat_owner  owns the schema; used only by `secure-chat-admin migrate`.
#   secure_chat_app    the relay; may read and write rows, may not create, alter or
#                      drop anything, so SQL injection or a compromised relay cannot
#                      change the schema or destroy tables wholesale.
# Passwords are read inside psql with backticks, so they never appear in argv.
set -eu

psql --set=ON_ERROR_STOP=1 --username="$POSTGRES_USER" --dbname="$POSTGRES_DB" <<'SQL'
\set owner_password `cat /run/secrets/db_owner_password`
\set app_password `cat /run/secrets/db_app_password`

CREATE ROLE secure_chat_owner LOGIN PASSWORD :'owner_password';
CREATE ROLE secure_chat_app LOGIN PASSWORD :'app_password';

ALTER DATABASE secure_chat OWNER TO secure_chat_owner;
ALTER SCHEMA public OWNER TO secure_chat_owner;
REVOKE ALL ON DATABASE secure_chat FROM PUBLIC;
GRANT CONNECT ON DATABASE secure_chat TO secure_chat_owner, secure_chat_app;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO secure_chat_app;

-- Tables and sequences that migrations create later are usable by the relay.
ALTER DEFAULT PRIVILEGES FOR ROLE secure_chat_owner IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO secure_chat_app;
ALTER DEFAULT PRIVILEGES FOR ROLE secure_chat_owner IN SCHEMA public
  GRANT USAGE, SELECT ON SEQUENCES TO secure_chat_app;

-- A stuck request must not hold locks or connections for long.
ALTER ROLE secure_chat_app SET statement_timeout = '5s';
ALTER ROLE secure_chat_app SET idle_in_transaction_session_timeout = '30s';
ALTER ROLE secure_chat_app CONNECTION LIMIT 40;
SQL
