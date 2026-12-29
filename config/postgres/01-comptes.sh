#!/bin/sh
# Comptes PostgreSQL du plan de contrôle (lot 6, ADR-0004). Exécuté UNE fois, à la
# création de la base (/docker-entrypoint-initdb.d), par le super-utilisateur.
#   siem_migrate : propriétaire du schéma, applique les migrations (one-shot) ;
#   siem_api     : compte du service, sans droit de créer ou modifier des tables
#                  (ses droits sur les tables sont donnés par les migrations).
# Mots de passe lus dans les secrets Docker, jamais en argument de commande.
set -eu
engine="$(cat /run/secrets/pg_engine_password)"
[ -n "$engine" ] || exit 1
export ENGINE_PASSWORD="$engine"
# Existing volumes skip entrypoint initialization. Run explicitly before migration.
if [ "${1:-}" = "--engine-only" ]; then
    psql -X -1 -f - -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
\getenv engine ENGINE_PASSWORD
SELECT format('CREATE ROLE siem_engine LOGIN PASSWORD %L', :'engine')
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname='siem_engine') \gexec
GRANT CONNECT ON DATABASE siem TO siem_engine;
GRANT USAGE ON SCHEMA public TO siem_engine;
SQL
    exit 0
fi
mig="$(cat /run/secrets/pg_migrate_password)"
api="$(cat /run/secrets/pg_api_password)"
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
     -v mig="$mig" -v api="$api" <<'SQL'
\getenv engine ENGINE_PASSWORD
CREATE ROLE siem_engine LOGIN PASSWORD :'engine';
CREATE ROLE siem_migrate LOGIN PASSWORD :'mig';
CREATE ROLE siem_api LOGIN PASSWORD :'api';
REVOKE ALL ON DATABASE siem FROM PUBLIC;
GRANT CONNECT ON DATABASE siem TO siem_migrate, siem_api, siem_engine;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
ALTER SCHEMA public OWNER TO siem_migrate;
GRANT USAGE ON SCHEMA public TO siem_api, siem_engine;
SQL
echo "[postgres] comptes siem_engine, siem_migrate et siem_api créés"
