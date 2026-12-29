-- AEGIS-006 lot A, follow-up: hide stored digests from siem_identity and trace
-- account changes. Run by siem_migrate, after 20261229000002_identity.sql.

-- Lets siem_identity list accounts without reading any hash
ALTER TABLE app_user
    ADD COLUMN has_password boolean NOT NULL GENERATED ALWAYS AS (password_hash IS NOT NULL) STORED;

-- Minimal trace of account changes until the platform audit of AEGIS-009.
-- `operator` is declared by whoever runs the command, not verified; NULL for the import.
-- Never a password, hash, token or digest.
CREATE TABLE account_event (
    id         bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at         timestamptz NOT NULL DEFAULT now(),
    command    text        NOT NULL
               CHECK (command IN ('import', 'add', 'password', 'roles', 'disable',
                                  'enable', 'token', 'revoke-tokens')),
    operator   text        CHECK (operator ~ '^[a-z0-9._-]{1,64}$'),
    tenant_id  uuid        NOT NULL REFERENCES tenant (id),
    user_id    uuid        NOT NULL REFERENCES app_user (id),
    roles      text[],
    CHECK ((operator IS NULL) = (command = 'import')),
    CHECK ((roles IS NOT NULL) = (command IN ('import', 'add', 'roles')))
);
CREATE INDEX account_event_user ON account_event (user_id, at);

CREATE FUNCTION account_event_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'account_event is append-only';
END $$;
CREATE TRIGGER account_event_no_change BEFORE UPDATE OR DELETE ON account_event
    FOR EACH ROW EXECUTE FUNCTION account_event_append_only();
CREATE TRIGGER account_event_no_truncate BEFORE TRUNCATE ON account_event
    FOR EACH STATEMENT EXECUTE FUNCTION account_event_append_only();

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'siem_identity') THEN
        -- Password hashes and token digests become write-only for this role. Its
        -- INSERT and UPDATE rights from the previous migration do not change.
        REVOKE SELECT ON app_user, api_token FROM siem_identity;
        GRANT SELECT (id, name, has_password, disabled_at) ON app_user TO siem_identity;
        GRANT SELECT (tenant_id, user_id, revoked_at) ON api_token TO siem_identity;
        -- Write-only, and the date always comes from the database.
        GRANT INSERT (command, operator, tenant_id, user_id, roles)
            ON account_event TO siem_identity;
    END IF;
END $$;
