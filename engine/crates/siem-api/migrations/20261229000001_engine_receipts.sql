-- AEGIS-005. A receipt is immutable. No original payload in the receipt log.
CREATE TABLE engine_receipt (
    tenant_id uuid NOT NULL,
    event_key bytea NOT NULL CHECK (octet_length(event_key) = 32),
    fingerprint bytea NOT NULL CHECK (octet_length(fingerprint) = 32),
    accepted_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, event_key)
);
CREATE TABLE engine_collision (
    tenant_id uuid NOT NULL,
    event_key bytea NOT NULL,
    fingerprint bytea NOT NULL CHECK (octet_length(fingerprint) = 32),
    detected_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, event_key, fingerprint),
    FOREIGN KEY (tenant_id, event_key) REFERENCES engine_receipt
);
-- One active writer per tenant. Do not fetch a new batch until pending is clear.
CREATE TABLE engine_checkpoint (
    tenant_id uuid PRIMARY KEY,
    snapshot bytea NOT NULL,
    pending bytea
);
DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'siem_engine') THEN
        GRANT SELECT, INSERT ON engine_receipt, engine_collision TO siem_engine;
        GRANT SELECT, INSERT, UPDATE (snapshot, pending) ON engine_checkpoint TO siem_engine;
    ELSIF EXISTS (SELECT FROM pg_roles WHERE rolname = 'siem_api') THEN
        RAISE EXCEPTION 'Provision siem_engine before upgrading';
    END IF;
END $$;
