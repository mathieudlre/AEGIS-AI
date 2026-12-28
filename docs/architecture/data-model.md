# Data model and event contract

## Logical relationships (ER model)

```mermaid
erDiagram
  TENANT ||--o{ MEMBERSHIP : owns
  USER ||--o{ MEMBERSHIP : has
  TENANT ||--o{ CONNECTOR : owns
  CONNECTOR ||--o{ EVENT : ingests
  TENANT ||--o{ RULE_VERSION : scopes
  RULE_VERSION ||--o{ ALERT : generates
  ALERT ||--o{ ALERT_EVIDENCE : links
  EVENT ||--o{ ALERT_EVIDENCE : supports
  TENANT ||--o{ INCIDENT : owns
  INCIDENT ||--o{ INCIDENT_ALERT : contains
  ALERT ||--o{ INCIDENT_ALERT : referenced
  INCIDENT ||--o{ AI_RUN : investigated
  INCIDENT ||--o{ PROPOSAL : has
  PROPOSAL ||--o{ APPROVAL : reviewed
  TENANT ||--o{ AUDIT_ENTRY : records
```

## Required fields and constraints

| Table | Key fields / invariants |
|---|---|
| tenant | id UUID, name, created_at |
| user | id, oidc issuer + subject unique; avoid passwords |
| membership | tenant_id, user_id, role; unique pair |
| connector | id, tenant_id, name, credential digest/reference, active, rotation timestamp |
| event | UUID, tenant_id, connector_id, source_event_id, observed_at, received_at, schema_version, event_type, actor, asset, outcome, sanitized_attributes JSONB, source_hash; unique (tenant_id, connector_id, source_event_id) |
| rule_version | tenant_id, stable rule_id, version, status, parameters, severity; immutable active versions |
| alert | tenant_id, rule_version_id, match_key, severity, status, first_seen, last_seen; unique deterministic alert fingerprint |
| alert_evidence | tenant_id, alert_id, event_id, relationship; composite tenant-aware foreign keys |
| incident | tenant_id, id, status, disposition, severity, title, version, created_at, updated_at |
| incident_alert | tenant_id, incident_id, alert_id; composite tenant-aware keys |
| incident_history | actor, tenant_id, incident_id, prior/new state, reason, timestamp |
| ai_run | tenant_id, incident_id, model, prompt version, evidence snapshot digest, status, validated output, token usage, error class |
| proposal | tenant_id, incident_id, action_type, canonical scope, reason, status, expires_at, policy_version, digest |
| approval | tenant_id, proposal_id, approver, decision, approved_digest, time; append-only |
| audit_entry | tenant_id, actor, action, resource ID, outcome, timestamp, request ID, sanitized metadata |
| job | tenant_id, type, idempotency_key, payload references, status, attempts, lease_until, available_at |

All cross-table relationships between tenant resources include tenant ID in constraints. Repository methods require a verified tenancy context. PostgreSQL row-level security is defense in depth if adopted; explicitly test role behavior and bypass risks. Do not trust a client-supplied tenant ID.

## Canonical event mapping
See [event schema](../../contracts/event.schema.json) and [synthetic example](../../labs/fixtures/events.json). It is AEGIS schema v1, inspired by structured security event practices, **not** a claim of full OCSF compliance. Normalizer maps each source via versioned adapter and stores provenance. Preserve distinction between observed and received timestamp. Reject unrecognized major schema version, malformed IDs and unsupported types. Limit free-form attributes and strip secrets before persistence.

## Retention and deletion
Proposed default: 14 days for ordinary synthetic events, 90 days for incident metadata/audit, configurable only by authorized admin. Incident evidence retention must remain consistent with linked events; retention job must preserve evidence for open cases or report explicit expiry. No legal retention claims. Backups have independent expiry and restore tests. Actual production retention and privacy rules require owner approval.
