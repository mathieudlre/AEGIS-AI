-- AEGIS-006 lot A: tenants, accounts, memberships and API tokens.
-- Run by siem_migrate. siem_api only reads these tables. Row-level security and
-- tenant_id on the existing tables come in lots B and C; until then AEGIS runs
-- with the single default tenant and no command creates a second one.

CREATE TABLE tenant (
    id         uuid        PRIMARY KEY,
    slug       text        NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9][a-z0-9-]{1,30}$'),
    name       text        NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
    status     text        NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    created_at timestamptz NOT NULL DEFAULT now()
);

-- Same UUID as DEFAULT_TENANT_ID in siem-core (checked by a test). Never change it:
-- it is hashed into stable alert identifiers.
INSERT INTO tenant (id, slug, name)
VALUES ('5e1ea1e7-0000-4000-8000-000000000001', 'default', 'Default tenant');

-- The slug and the id are immutable: slugs end up in broker subjects and index names.
CREATE FUNCTION tenant_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.id IS DISTINCT FROM OLD.id OR NEW.slug IS DISTINCT FROM OLD.slug THEN
        RAISE EXCEPTION 'tenant id and slug are immutable';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER tenant_immutable BEFORE UPDATE ON tenant
    FOR EACH ROW EXECUTE FUNCTION tenant_immutable();

-- One person, one account, one login name for the whole platform (decision Q7).
-- Accounts are disabled, never deleted: audit records store the actor as a name,
-- and a reused name would inherit that history.
CREATE TABLE app_user (
    id               uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    name             text        NOT NULL UNIQUE CHECK (name ~ '^[a-z0-9._-]{1,64}$'),
    password_hash    text        CHECK (password_hash LIKE '$argon2id$%'),
    external_issuer  text,
    external_subject text,
    platform_admin   boolean     NOT NULL DEFAULT false,
    disabled_at      timestamptz,
    created_at       timestamptz NOT NULL DEFAULT now(),
    UNIQUE (external_issuer, external_subject),
    CHECK ((external_issuer IS NULL) = (external_subject IS NULL))
);

CREATE TABLE membership (
    tenant_id  uuid        NOT NULL REFERENCES tenant (id),
    user_id    uuid        NOT NULL REFERENCES app_user (id),
    roles      text[]      NOT NULL
               CHECK (cardinality(roles) > 0
                      AND roles <@ ARRAY['viewer', 'analyst', 'reviewer', 'tenant_admin', 'auditor']::text[]),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, user_id)
);
CREATE INDEX membership_user ON membership (user_id);

-- A token belongs to exactly one tenant and one member. Only its SHA-256 is kept.
CREATE TABLE api_token (
    token_sha256 text        PRIMARY KEY CHECK (token_sha256 ~ '^[0-9a-f]{64}$'),
    tenant_id    uuid        NOT NULL,
    user_id      uuid        NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    revoked_at   timestamptz,
    FOREIGN KEY (tenant_id, user_id) REFERENCES membership (tenant_id, user_id)
);
CREATE INDEX api_token_member ON api_token (tenant_id, user_id);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'siem_api') THEN
        -- Existing volumes: a missing role must not silently lose its grants.
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'siem_identity') THEN
            RAISE EXCEPTION 'Provision siem_identity before upgrading';
        END IF;
        GRANT SELECT ON tenant, app_user, membership, api_token TO siem_api;
    END IF;
    -- Day-to-day account administration (one-shot command, no DDL, no ownership).
    -- The role itself is provisioned by config/postgres/01-comptes.sh.
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'siem_identity') THEN
        GRANT USAGE ON SCHEMA public TO siem_identity;
        GRANT SELECT ON tenant TO siem_identity;
        GRANT SELECT ON app_user, membership, api_token TO siem_identity;
        -- Column by column: it cannot rename or delete an account, move a token to
        -- another member, or grant platform_admin.
        GRANT INSERT (name, password_hash), UPDATE (password_hash, disabled_at)
            ON app_user TO siem_identity;
        GRANT INSERT (tenant_id, user_id, roles), UPDATE (roles) ON membership TO siem_identity;
        GRANT INSERT (token_sha256, tenant_id, user_id), UPDATE (revoked_at)
            ON api_token TO siem_identity;
    END IF;
END $$;
